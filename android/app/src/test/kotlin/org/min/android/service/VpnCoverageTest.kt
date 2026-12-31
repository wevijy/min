// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowNetwork
import org.robolectric.shadows.ShadowNetworkCapabilities

/**
 * TASK-474: a VPN that covers Min drops its Wi-Fi neighbours' packets, and
 * the app said nothing. The "Network" screen says so while Wi-Fi is on, and
 * stops as soon as the VPN no longer covers Min.
 */
@RunWith(RobolectricTestRunner::class)
class VpnCoverageTest {

    private val connectivity =
        RuntimeEnvironment.getApplication().getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    private fun caps(vararg transports: Int): NetworkCapabilities =
        ShadowNetworkCapabilities.newInstance().also { c ->
            transports.forEach { shadowOf(c).addTransportType(it) }
        }

    @Test
    fun a_vpn_default_network_covers_the_app() {
        assertTrue(vpnCoversApp(caps(NetworkCapabilities.TRANSPORT_VPN, NetworkCapabilities.TRANSPORT_WIFI)))
        assertFalse(vpnCoversApp(caps(NetworkCapabilities.TRANSPORT_WIFI)))
        assertFalse(vpnCoversApp(null))
    }

    @Test
    fun the_hint_needs_wifi_on_and_a_vpn() {
        assertTrue(wifiVpnHint(wifiOn = true, vpnCovers = true))
        assertFalse(wifiVpnHint(wifiOn = false, vpnCovers = true))
        assertFalse(wifiVpnHint(wifiOn = true, vpnCovers = false))
    }

    /** AC#2: the answer follows the default-network callback, no restart. */
    @Test
    fun the_answer_follows_the_callback_and_stops_on_close() {
        val seen = mutableListOf<Boolean>()
        val handle = VpnCoverage(connectivity).observe { seen += it }
        val callbacks = shadowOf(connectivity).networkCallbacks
        assertEquals(1, callbacks.size)
        val network: Network = ShadowNetwork.newInstance(1)

        callbacks.single().onCapabilitiesChanged(network, caps(NetworkCapabilities.TRANSPORT_VPN))
        callbacks.single().onCapabilitiesChanged(network, caps(NetworkCapabilities.TRANSPORT_WIFI))
        callbacks.single().onCapabilitiesChanged(network, caps(NetworkCapabilities.TRANSPORT_VPN))
        callbacks.single().onLost(network)
        assertEquals(listOf(true, false, true, false), seen)

        // The default moved to a VPN, then the old Wi-Fi network went: still covered.
        val wifi: Network = ShadowNetwork.newInstance(2)
        callbacks.single().onCapabilitiesChanged(network, caps(NetworkCapabilities.TRANSPORT_VPN))
        callbacks.single().onLost(wifi)
        assertEquals(listOf(true, false, true, false, true), seen)

        handle.close()
        assertEquals(0, shadowOf(connectivity).networkCallbacks.size)
    }
}
