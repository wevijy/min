// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import org.min.android.service.BleBlocker
import timber.log.Timber

/**
 * TASK-464: what a connection test needs to know of the phone, as one
 * journal line: the transports asked for and up, what blocks BLE, the
 * battery exemption and how many links are up by kind. Numbers, booleans and
 * an enum name only; the links are counted, never named.
 */
data class DiagState(
    val wifi: Boolean,
    val ble: Boolean,
    val tcp: Int,
    val up: Boolean,
    val radio: Boolean,
    val blocker: BleBlocker?,
    val batteryExempt: Boolean,
    val autoPeers: Int,
    val blePeers: Int,
    val tcpPeers: Int,
) {
    /**
     * What a change is judged by: the link counts move with every peer
     * that comes and goes and would spend the journal, so they ride along
     * without triggering a line.
     */
    val key: String get() = copy(autoPeers = 0, blePeers = 0, tcpPeers = 0).toString()

    /** Write the line. */
    fun note() = Timber.i(TEMPLATE, *args())

    internal fun args(): Array<Any?> =
        arrayOf(wifi, ble, tcp, up, radio, blocker, batteryExempt, autoPeers, blePeers, tcpPeers)

    companion object {
        internal const val TEMPLATE =
            "state wifi=%b ble=%b tcp=%d up=%b radio=%b ble_blocker=%s battery_exempt=%b " +
                "auto_peers=%d ble_peers=%d tcp_peers=%d"

        /** Count the [links] (`udp://`, `ble://`, `tcp://` addresses) by kind into a state. */
        fun of(
            wifi: Boolean,
            ble: Boolean,
            tcp: Int,
            up: Boolean,
            radio: Boolean,
            blocker: BleBlocker?,
            batteryExempt: Boolean,
            links: Collection<String>,
        ) = DiagState(
            wifi, ble, tcp, up, radio, blocker, batteryExempt,
            autoPeers = links.count { it.startsWith("udp://") },
            blePeers = links.count { it.startsWith("ble://") },
            tcpPeers = links.count { it.startsWith("tcp://") },
        )
    }
}
