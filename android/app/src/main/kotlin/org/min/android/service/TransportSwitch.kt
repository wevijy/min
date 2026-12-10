// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import androidx.annotation.StringRes
import org.min.android.R
import uniffi.min_ffi.FfiException

/** TASK-477: the transports a node runs on: Wi-Fi (AutoInterface), BLE and the TCP nodes. */
internal data class TransportSet(val wifi: Boolean, val ble: Boolean, val tcpNodes: List<String>) {
    /** Nothing to run on: a node that is not running is not started for it. */
    val isEmpty: Boolean get() = !wifi && !ble && tcpNodes.isEmpty()
}

/** TASK-477: the set the running node was last started or switched to, and its identity. */
internal data class AppliedTransport(val identity: String, val set: TransportSet)

/**
 * TASK-477: whether the running node takes [target] by `setLocalTransports`,
 * without a stop and a start. The start reads the sealed identity and so
 * needs the device key; the switch does not.
 *
 * Wi-Fi and BLE switch on a running node, and TCP nodes are added to it
 * and taken away one by one (TASK-613 `addTcpPeers`, TASK-616
 * `removeTcpPeers`). Only a node that is not running ([running] `null`) or
 * another identity go through a stop (and a start).
 *
 * TASK-479: so does nothing left to run on: the node keeps running with no
 * interface, and the last transport comes back by a switch too, with the
 * key locked. Only "Stop" stops it.
 */
internal fun switchesHot(running: AppliedTransport?, identity: String, target: TransportSet): Boolean =
    running != null && running.identity == identity

/** TASK-579: what a switch does to the BLE radio. */
internal enum class BleSwitchMove { KEEP, SPAWN, STOP }

/**
 * TASK-579: the BLE radio after a switch from [wasBle] to [wantBle]. A radio
 * that gave up at its start ([radioRunning] false: no permission, Bluetooth
 * off) is replaced by a fresh one even when BLE stays on — the grant from
 * the system settings comes back as a switch to the same set, and keeping
 * the dead radio left Bluetooth down behind a gate that went away.
 */
internal fun bleSwitchMove(wasBle: Boolean, wantBle: Boolean, radioRunning: Boolean): BleSwitchMove = when {
    wasBle && !wantBle -> BleSwitchMove.STOP
    wantBle && (!wasBle || !radioRunning) -> BleSwitchMove.SPAWN
    else -> BleSwitchMove.KEEP
}

/** TASK-613: the TCP nodes of [target] the [running] node does not have yet. */
internal fun addedTcpNodes(running: TransportSet, target: TransportSet): List<String> =
    target.tcpNodes.filterNot { it in running.tcpNodes }

/** TASK-616: the TCP nodes the [running] node has and [target] does not keep. */
internal fun removedTcpNodes(running: TransportSet, target: TransportSet): List<String> =
    running.tcpNodes.filterNot { it in target.tcpNodes }

/**
 * TASK-517: the set to persist and to show once an apply of [asked] ended,
 * so the toggles never read a set that does not run.
 *
 * - It went through: [asked] without the [refused] TCP nodes — each answered
 *   but did not confirm the `id=` of its link, and was not connected
 *   (`refused_tcp_peers`). Wi-Fi asked for without an interface keeps the
 *   wish, as before: the start skipped it without failing.
 * - It failed: what still runs ([running]; `null` when no node runs — a
 *   failed start stopped the old one first).
 * - `null` — leave the persisted set: the device key was locked
 *   ([FfiException.DekLocked]), which refuses the start, not the set; the
 *   next opening of Min brings the set up again (as the shade's TASK-471).
 */
internal fun settledTransport(
    asked: TransportSet,
    running: TransportSet?,
    failure: Exception?,
    refused: List<String>,
): TransportSet? = when {
    failure is FfiException.DekLocked -> null
    failure != null -> running ?: TransportSet(wifi = false, ble = false, tcpNodes = emptyList())
    else -> asked.copy(tcpNodes = asked.tcpNodes.filterNot { it in refused })
}

/**
 * TASK-517: the start of the error the core gives a node that answered but
 * did not confirm the `id=` of its link (`tcp_peer.rs`): for a start that had
 * nothing else to run on, and for the line [MinService] sends for a node
 * refused while the rest started.
 */
internal const val NODE_NOT_CONFIRMED = "node not confirmed"

/**
 * TASK-683: the line [MinService] sends when the start refused data a newer
 * Min wrote (the database schema or the sealed identity).
 */
internal const val NEEDS_NEWER_APP = "needs a newer Min"

/**
 * TASK-517: the text for a transport error line of [MinService]: an
 * unconfirmed node says so, data of a newer Min asks to update (TASK-683),
 * anything else keeps the general "could not connect".
 */
@StringRes
internal fun transportErrorText(message: String): Int = when {
    message.startsWith(NODE_NOT_CONFIRMED) -> R.string.err_node_not_confirmed
    message.startsWith(NEEDS_NEWER_APP) -> R.string.err_needs_newer_app
    else -> R.string.err_node_connect
}
