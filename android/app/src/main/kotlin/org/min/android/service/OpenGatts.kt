// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/**
 * TASK-473: every GATT client this radio opened and has not closed, from the dial on.
 *
 * A stop used to close only the links that had finished their handshake. A scan result
 * delivered just after the stop, or a dial still under way at it, left a connection
 * nobody owned: it finished the handshake with the radio off, and the neighbour kept
 * this phone "nearby" for as long as the radio held it (stand, 2026-12-24).
 *
 * [dial] and [closeAll] exclude each other, so a dial either is refused or is closed by
 * the stop. [close] is `BluetoothGatt.close` in the app.
 */
internal class OpenGatts<G : Any>(private val close: (G) -> Unit) {
    private val open = HashSet<G>()
    private var accepting = false

    /** The radio starts: dials are let out from now on. */
    @Synchronized
    fun begin() {
        accepting = true
    }

    /** The client [connect] opened; `null` when the stack refused it or the radio is stopped. */
    @Synchronized
    fun dial(connect: () -> G?): G? =
        if (accepting) connect()?.also { open.add(it) } else null

    /** Whether [gatt] is still open here. */
    @Synchronized
    fun holds(gatt: G): Boolean = gatt in open

    /** [gatt] disconnected: closed and forgotten. */
    @Synchronized
    fun ended(gatt: G) {
        open.remove(gatt)
        runCatching { close(gatt) }
    }

    /** TASK-899: closes the clients [which] picks, before any answer from the peer; how many. */
    @Synchronized
    fun giveUp(which: (G) -> Boolean): Int {
        val picked = open.filter(which)
        picked.forEach { ended(it) }
        return picked.size
    }

    /** The radio stops: no dial from now on, and every client still open is closed. */
    @Synchronized
    fun closeAll() {
        accepting = false
        open.forEach { runCatching { close(it) } }
        open.clear()
    }
}
