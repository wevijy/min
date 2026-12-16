// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.min.android.uri.NetMark
import org.min.android.uri.NodeProfile
import org.min.android.uri.NodeUri
import org.min.android.uri.nodeEndpointOf
import org.min.android.uri.nodeExpectIdOf
import org.min.android.uri.nodeKeyOf
import org.min.android.uri.nodePinOf
import org.min.android.uri.nodeProfilesOf
import org.min.android.uri.nodeSniOf
import org.min.android.uri.nodeWrapperOf
import uniffi.min_ffi.TcpPeer
import uniffi.min_ffi.TcpProfile

/**
 * TASK-776: the kind of network the phone is on, matched against a profile's
 * network mark ([NetMark]).
 */
enum class NetKind { WIFI, CELL, OTHER }

/** Whether a road marked [mark] is meant for this network; no mark fits any. */
internal fun NetKind.fits(mark: NetMark?): Boolean = when (mark) {
    null -> true
    NetMark.WIFI -> this == NetKind.WIFI
    NetMark.CELL -> this == NetKind.CELL
}

/**
 * TASK-776: the order to try a node's [profiles] in
 * (`plans/transport-candidates-2026-12.md` §7.3): the one that worked last on this
 * network ([remembered], its `host:port`), then those whose mark fits [kind], then
 * the rest — each group in the link's order. A road with another mark goes last
 * rather than away: a late try is better than none.
 */
internal fun profileTryOrder(profiles: List<NodeProfile>, kind: NetKind, remembered: String?): List<Int> {
    val first = profiles.indexOfFirst { it.endpoint() == remembered }.takeIf { it >= 0 }
    val others = profiles.indices.filter { it != first }
    val (fitting, rest) = others.partition { kind.fits(profiles[it].mark) }
    return listOfNotNull(first) + fitting + rest
}

/**
 * TASK-776: the key a working road is remembered under. Coarse on purpose: the
 * SSID needs the location permission, so every Wi-Fi network shares one entry;
 * a cellular one is told apart by its operator (MCC+MNC), which needs none. The
 * key never leaves the phone (as Psiphon keeps its network ID).
 */
internal fun networkKey(kind: NetKind, operator: String?): String = when (kind) {
    NetKind.WIFI -> "wifi"
    NetKind.CELL -> operator?.takeIf { it.isNotBlank() }?.let { "cell:$it" } ?: "cell"
    NetKind.OTHER -> "other"
}

/**
 * TASK-776: which road of a saved node worked last on each network, kept on the
 * phone. The value is the road's `host:port`, not its number, so an edited link
 * never points the memory at another road.
 *
 * The whole memory is one value — lines `<node>|<network>\t<host:port>` — that
 * [read]/[write] keep sealed, as the node list is: a key of its own per node and
 * network would put the operator code in the clear in the preference names. At
 * most [MAX_ENTRIES] lines; a new one pushes out the oldest.
 */
internal class NodeRoadMemory(
    private val read: () -> String?,
    private val write: (String) -> Unit,
) {
    /** The road of [entry] that worked last on [network]; `null` if none. */
    fun working(entry: String, network: String): String? = entries()[key(entry, network)]

    /** [endpoint] carried [entry] on [network]; ignored if it is not one of its roads. */
    fun remember(entry: String, network: String, endpoint: String) {
        if (nodeProfilesOf(entry).none { it.endpoint() == endpoint }) return
        val key = key(entry, network)
        val all = entries()
        if (all[key] == endpoint) return
        all.remove(key)
        all[key] = endpoint
        while (all.size > MAX_ENTRIES) all.remove(all.keys.first())
        write(all.entries.joinToString("\n") { "${it.key}\t${it.value}" })
    }

    private fun entries(): LinkedHashMap<String, String> {
        val out = LinkedHashMap<String, String>()
        read()?.lineSequence()?.forEach { line ->
            val key = line.substringBefore('\t', "")
            val value = line.substringAfter('\t', "")
            if (key.isNotEmpty() && value.isNotEmpty()) out[key] = value
        }
        return out
    }

    private fun key(entry: String, network: String) =
        "${nodeKeyOf(entry) ?: nodeEndpointOf(entry) ?: entry}|$network"

    companion object {
        /** Most node-and-network pairs remembered. */
        const val MAX_ENTRIES = 64
    }
}

/**
 * A saved node entry to the server `start_combined` connects to, its roads in the
 * order for a phone on [kind] whose road [remembered] worked last. `null` when the
 * entry no longer parses (corrupted prefs).
 */
internal fun tcpPeerOf(entry: String, kind: NetKind = NetKind.OTHER, remembered: String? = null): TcpPeer? {
    val addr = nodeEndpointOf(entry) ?: return null
    val profiles = if (entry.startsWith("min://")) NodeUri.parse(entry)?.profiles.orEmpty() else emptyList()
    val order = if (profiles.size > 1) profileTryOrder(profiles, kind, remembered) else emptyList()
    return TcpPeer(
        addr = addr,
        expectIdHex = nodeExpectIdOf(entry),
        wrapper = nodeWrapperOf(entry),
        pin = nodePinOf(entry),
        sni = nodeSniOf(entry),
        alternates = profiles.drop(1).map { TcpProfile(it.endpoint(), it.wrapper, it.pin, it.sni) },
        tryOrder = order.map { it.toUInt() },
    )
}
