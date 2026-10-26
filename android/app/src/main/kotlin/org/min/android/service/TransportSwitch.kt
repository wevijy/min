// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/** TASK-477: the transports a node runs on: Wi-Fi (AutoInterface), BLE and the TCP nodes. */
internal data class TransportSet(val wifi: Boolean, val ble: Boolean, val tcpNodes: List<String>) {
    /** Nothing to run on: the node stops. */
    val isEmpty: Boolean get() = !wifi && !ble && tcpNodes.isEmpty()
}

/** TASK-477: the set the running node was last started or switched to, and its identity. */
internal data class AppliedTransport(val identity: String, val set: TransportSet)

/**
 * TASK-477: whether the running node takes [target] by `setLocalTransports`,
 * without a stop and a start. The start reads the sealed identity and so
 * needs the device key; the switch does not.
 *
 * Only Wi-Fi and BLE switch on a running node. A node that is not running
 * ([running] `null`), another identity, another TCP set, or nothing left
 * to run on still go through a stop (and a start).
 */
internal fun switchesHot(running: AppliedTransport?, identity: String, target: TransportSet): Boolean =
    running != null &&
        running.identity == identity &&
        running.set.tcpNodes == target.tcpNodes &&
        !target.isEmpty
