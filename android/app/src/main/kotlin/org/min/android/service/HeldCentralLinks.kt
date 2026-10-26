// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/**
 * TASK-472: the GATT server's links to authenticated centrals, by device address,
 * and what a second connection from the same central does to them.
 *
 * Android's `BluetoothGattServerCallback` names a connection by its
 * `BluetoothDevice`, that is by the central's address, so two connections from one
 * central share every key the radio has. A desktop central holding a phone dials
 * the phone again under its next rotated address and gets a second connection
 * from the same controller address (field 2026-10-26, HCI handles `0x0200` and
 * `0x0201`). Before this class the second connection reset the held link, 5 of 5
 * times in the phone's journal of that day: its challenge met `Authed` and the
 * server dropped the link (`OUT_OF_ORDER`, 3), or its end (`STATE_DISCONNECTED`)
 * was taken as the held link's (2).
 *
 * What tells a second connection apart, from the same journal: it brings no
 * `STATE_CONNECTED` (0 of those 5 did), but it starts with an MTU exchange, which
 * ATT allows once per connection (the other 1115 MTU lines each follow a
 * `STATE_CONNECTED`), then reads the Identity char and writes its RX label — signs
 * a held link never gives again
 * ([onConnectionSign], [takeSecondLabel]). A disconnect carries no such sign, so
 * one that follows a second connection is taken as the second connection's only
 * while the held link's data still flows ([quietMs]), and the held link then has
 * to carry data again within [quietMs] or it is dropped ([silentSince]).
 * Whether Android still delivers the held connection's traffic after a disconnect
 * of the same device is UNCONFIRMED: after the one of 08:16:11 the next connection
 * came with a `STATE_CONNECTED`, as if the stack had let the device go. The wait
 * bounds the cost if it did: a link reported up for at most [quietMs] too long.
 *
 * Thread-safe: GATT callbacks arrive on binder threads.
 */
internal class HeldCentralLinks(private val quietMs: Long) {

    /** What a second handshake from a held central does to the held link. */
    enum class Rehandshake { KEEP_HELD, DROP_HELD }

    /** Whose end a disconnect of a held central's address is taken as. */
    enum class Gone { SECOND_CONNECTION, HELD_LINK }

    private class Held(var lastInboundMs: Long) {
        var second = false
        var secondLabelTaken = false
        var probationSinceMs: Long? = null
    }

    private val held = HashMap<String, Held>()

    /** The central on [addr] proved its pair: its link is held from [nowMs]. */
    @Synchronized
    fun onAuthenticated(addr: String, nowMs: Long) {
        held[addr] = Held(nowMs)
    }

    /** Whether [addr] holds an authenticated link. */
    @Synchronized
    fun holds(addr: String): Boolean = addr in held

    /**
     * An event only a new connection makes (connect, MTU exchange, Identity read) on
     * [addr]; `true` when it marks a second connection beside the held link.
     */
    @Synchronized
    fun onConnectionSign(addr: String): Boolean {
        val link = held[addr] ?: return false
        if (link.second) return false
        markSecond(link)
        return true
    }

    /** A label-sized RX write on [addr]: `true` when it is the second connection's label, not data. */
    @Synchronized
    fun takeSecondLabel(addr: String): Boolean {
        val link = held[addr] ?: return false
        if (!link.second || link.secondLabelTaken) return false
        link.secondLabelTaken = true
        return true
    }

    /** Data from [addr] reached the core; `true` when it ends the wait begun by an ambiguous disconnect. */
    @Synchronized
    fun onInbound(addr: String, nowMs: Long): Boolean {
        val link = held[addr] ?: return false
        link.lastInboundMs = nowMs
        val waited = link.probationSinceMs != null
        link.probationSinceMs = null
        return waited
    }

    /**
     * A challenge on [addr] while its link is `Authed`: a second connection's. The held
     * link stays while its data flows, and that connection's end is then its own; a
     * held link quiet for [quietMs] gives way, as before TASK-472.
     */
    @Synchronized
    fun onRehandshake(addr: String, nowMs: Long): Rehandshake {
        val link = held[addr] ?: return Rehandshake.DROP_HELD
        if (!flows(link, nowMs)) return Rehandshake.DROP_HELD
        if (!link.second) markSecond(link)
        return Rehandshake.KEEP_HELD
    }

    /**
     * `STATE_DISCONNECTED` for [addr]: the second connection's while one is up and the
     * held link's data flows; the held link then waits for data ([silentSince]).
     */
    @Synchronized
    fun onDisconnected(addr: String, nowMs: Long): Gone {
        val link = held[addr] ?: return Gone.HELD_LINK
        if (!link.second || !flows(link, nowMs)) return Gone.HELD_LINK
        link.second = false
        link.secondLabelTaken = false
        link.probationSinceMs = nowMs
        return Gone.SECOND_CONNECTION
    }

    /** Whether [addr] still waits, with no data since, on the ambiguous disconnect of [sinceMs]. */
    @Synchronized
    fun silentSince(addr: String, sinceMs: Long): Boolean = held[addr]?.probationSinceMs == sinceMs

    @Synchronized
    fun forget(addr: String) {
        held.remove(addr)
    }

    @Synchronized
    fun clear() {
        held.clear()
    }

    private fun markSecond(link: Held) {
        link.second = true
        link.secondLabelTaken = false
    }

    private fun flows(link: Held, nowMs: Long): Boolean = nowMs - link.lastInboundMs < quietMs
}
