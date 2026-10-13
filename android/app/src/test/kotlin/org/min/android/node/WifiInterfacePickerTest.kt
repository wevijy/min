// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * ANDROID-IFACE-PICKER-DUPLICATED-IN-KOTLIN: the interface selection rule.
 *
 * Before deduplication the selection lived in two copies and was **not covered by
 * anything** — both implementations called `NetworkInterface.getNetworkInterfaces()`, which
 * does not exist in plain JVM. The rule was moved into the pure [chooseInterfaceName]
 * for exactly that reason: the enumeration stays system-side, and the choice is verified.
 *
 * Limits: the enumeration of interfaces ([pickWifiInterface]) is NOT checked here —
 * only the rule applied to an already collected list.
 */
class WifiInterfacePickerTest {

    @Test
    fun without_link_local_v6_nothing_is_chosen() {
        // An interface without fe80::* is useless for AutoInterface: addressing
        // is built on link-local.
        assertNull(
            chooseInterfaceName(
                listOf(
                    WifiCandidate("eth0", hasLinkLocalV6 = false),
                    WifiCandidate("wlan0", hasLinkLocalV6 = false),
                ),
            ),
        )
    }

    @Test
    fun empty_list_is_null() {
        assertNull(chooseInterfaceName(emptyList()))
    }

    @Test
    fun wlan_wins_over_other_names() {
        // Order in the list vs name priority: wlan0 comes second, but it
        // must win — otherwise on a phone with an active rmnet (cellular) the mesh
        // would come up on the wrong interface.
        assertEquals(
            "wlan0",
            chooseInterfaceName(
                listOf(
                    WifiCandidate("rmnet0", hasLinkLocalV6 = true),
                    WifiCandidate("wlan0", hasLinkLocalV6 = true),
                ),
            ),
        )
    }

    @Test
    fun non_wlan_is_taken_when_no_wlan_present() {
        assertEquals(
            "eth0",
            chooseInterfaceName(listOf(WifiCandidate("eth0", hasLinkLocalV6 = true))),
        )
    }

    @Test
    fun link_local_filter_runs_before_name_priority() {
        // wlan0 without fe80::* must NOT bypass a usable eth0: the name priority
        // applies to already filtered ones, not the other way around.
        assertEquals(
            "eth0",
            chooseInterfaceName(
                listOf(
                    WifiCandidate("wlan0", hasLinkLocalV6 = false),
                    WifiCandidate("eth0", hasLinkLocalV6 = true),
                ),
            ),
        )
    }

    @Test
    fun order_is_stable_among_equally_ranked() {
        // Two wlan interfaces (wlan0 + wlan1 on some firmware):
        // the first in the list wins, not a random one — otherwise the choice would drift
        // between restarts, and "the wrong interface" would read as a flake.
        assertEquals(
            "wlan0",
            chooseInterfaceName(
                listOf(
                    WifiCandidate("wlan0", hasLinkLocalV6 = true),
                    WifiCandidate("wlan1", hasLinkLocalV6 = true),
                ),
            ),
        )
    }
}
