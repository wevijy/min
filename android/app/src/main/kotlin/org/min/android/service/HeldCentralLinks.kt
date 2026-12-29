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
 * ([onConnectionSign], [takeSecondLabel]). Those signs only ever refuse or drop
 * something; none keeps a link. Only the held link's own traffic, which reaches
 * [onInbound] once its address is `Authed`, keeps it through a second handshake
 * ([onRehandshake]).
 *
 * TASK-867: a handshake that comes with none of the signs of a new connection (no
 * `STATE_CONNECTED`, no MTU exchange) comes over the held link's own connection: the
 * central closed its side and dialled again, while the connection stayed up under it
 * (another link of the two phones shares it), so this side heard of no disconnect. The
 * session the held link stood for is over, and the new handshake replaces it
 * ([Rehandshake.RESTART]). Kept instead, it refused the central for the whole quiet
 * window (stand, 2026-12-23). Whoever could fake this could as well connect and
 * disconnect, which ends the held link already; ingest still waits for a new proof.
 *
 * A disconnect always ends the held link (the radio calls [forget]): review of
 * `9dee951d`. The signs above come from anyone who can use the central's address,
 * so taking a disconnect as the second connection's would leave the address
 * `Authed` for whoever comes next, against the rule of `43aea393` (see
 * `followBluetoothState`): no address reaches ingest again without a new challenge.
 * A probation that refuses ingest until a new proof buys nothing either: the
 * desktop central never re-handshakes a live link (`min-transport` `ble/central.rs`,
 * the data loop after `PeerConnected`), so the held link would carry nothing until
 * it reconnects anyway.
 *
 * Thread-safe: GATT callbacks arrive on binder threads.
 */
internal class HeldCentralLinks(private val quietMs: Long) {

    /** What a second handshake from a held central does to the held link. */
    enum class Rehandshake {
        /** A second connection's: refused, the held link stays. */
        KEEP_HELD,

        /** The held link is quiet: both go. */
        DROP_HELD,

        /** The held link's own connection starts over: the new handshake takes its place. */
        RESTART,
    }

    private class Held(var lastInboundMs: Long) {
        var second = false
        var newConnection = false
        var secondLabelTaken = false
        var ownConnectMs: Long? = null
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
     * [newConnection] is `false` for the Identity read, which a central dialling again
     * over the held connection makes too.
     */
    @Synchronized
    fun onConnectionSign(addr: String, newConnection: Boolean = true): Boolean {
        val link = held[addr] ?: return false
        if (newConnection) link.newConnection = true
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

    /** TASK-899: this side asked the stack at [nowMs] to keep the link on [addr] (`connect()`). */
    @Synchronized
    fun onOwnConnect(addr: String, nowMs: Long) {
        held[addr]?.ownConnectMs = nowMs
    }

    /**
     * Whether a connected state on [addr] at [nowMs] only answers [onOwnConnect]: once, and
     * within [OWN_CONNECT_ANSWER_MS]. It is no sign of a second connection then.
     */
    @Synchronized
    fun takeOwnConnectAnswer(addr: String, nowMs: Long): Boolean {
        val link = held[addr] ?: return false
        val asked = link.ownConnectMs ?: return false
        link.ownConnectMs = null
        return nowMs - asked < OWN_CONNECT_ANSWER_MS
    }

    /** Data from the `Authed` [addr] reached the core at [nowMs]. */
    @Synchronized
    fun onInbound(addr: String, nowMs: Long) {
        held[addr]?.lastInboundMs = nowMs
    }

    /**
     * A challenge on [addr] while its link is `Authed`: a second connection's, or the
     * held connection starting over ([Rehandshake.RESTART]). Against a second connection
     * the held link stays while its data flows; a held link quiet for [quietMs] gives way, as
     * before TASK-472. The second connection's end then ends the held link too.
     */
    @Synchronized
    fun onRehandshake(addr: String, nowMs: Long): Rehandshake {
        val link = held[addr] ?: return Rehandshake.DROP_HELD
        if (!flows(link, nowMs)) return Rehandshake.DROP_HELD
        return if (link.newConnection) Rehandshake.KEEP_HELD else Rehandshake.RESTART
    }

    /** Whether the label of the handshake now under way on [addr] has come ([takeSecondLabel]). */
    @Synchronized
    fun secondLabelTaken(addr: String): Boolean = held[addr]?.secondLabelTaken == true

    /** The link on [addr] is gone: disconnected or dropped. */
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

    companion object {
        /** How long after our own `connect()` a connected state is taken for its answer. */
        const val OWN_CONNECT_ANSWER_MS = 2_000L
    }
}
