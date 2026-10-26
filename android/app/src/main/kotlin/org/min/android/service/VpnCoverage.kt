// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities

/**
 * TASK-474: a VPN covers this app when the app's default network is a VPN.
 * Field 2026-10-26: such a phone sends on Wi-Fi but drops what its
 * neighbours send before Min's sockets (`/proc/net/udp6` drops grew,
 * `rx_queue` stayed 0); excluding Min in the VPN app brought them back.
 */
fun vpnCoversApp(caps: NetworkCapabilities?): Boolean =
    caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true

/** TASK-474: say so on the Wi-Fi row only while Wi-Fi is on in Min. */
fun wifiVpnHint(wifiOn: Boolean, vpnCovers: Boolean): Boolean = wifiOn && vpnCovers

/**
 * TASK-474: follows whether a VPN covers this app, through the app's
 * default-network callback, so the hint goes as soon as the VPN stops
 * covering Min — no restart.
 */
class VpnCoverage(private val connectivity: ConnectivityManager) {

    /** Calls [onChange] with every new answer, from a binder thread; [AutoCloseable.close] stops. */
    fun observe(onChange: (Boolean) -> Unit): AutoCloseable {
        val callback = object : ConnectivityManager.NetworkCallback() {
            @Volatile
            private var current: Network? = null

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                current = network
                onChange(vpnCoversApp(caps))
            }

            // No default network at all: nothing to be covered by. A loss of
            // the network the default already moved away from says nothing.
            override fun onLost(network: Network) {
                if (network != current) return
                current = null
                onChange(false)
            }
        }
        // The default network is per app: a VPN that excludes Min is not Min's default.
        connectivity.registerDefaultNetworkCallback(callback)
        return AutoCloseable { connectivity.unregisterNetworkCallback(callback) }
    }
}
