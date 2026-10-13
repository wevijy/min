// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

import java.net.Inet6Address
import java.net.NetworkInterface

/**
 * ANDROID-IFACE-PICKER-DUPLICATED-IN-KOTLIN: the only place where
 * the network interface for AutoInterface is chosen.
 *
 * Previously the choice lived in two copies — `MinService` (the reapply path) and
 * `NodeViewModel` (the transport toggle) — and the doc block of the second openly called
 * itself a copy. A copy diverges silently: an edit in one branch leaves the second
 * on the old behaviour, and the difference shows only on a device with several
 * interfaces. The device is not persisted (its link-local address changes), so it is derived
 * on the spot by both sides — all the more reason to have one
 * implementation.
 *
 * The split into [chooseInterfaceName] and [pickWifiInterface] is made for
 * testability: enumerating the interfaces is a system call, which does not exist in a
 * plain JVM, but the **selection rule** is checked by a unit test and until now was not
 * covered by anything.
 */

/** A candidate for selection: the interface name and a sign of a link-local IPv6 address. */
data class WifiCandidate(val name: String, val hasLinkLocalV6: Boolean)

/**
 * The selection rule: the first candidate with fe80::*, all else equal — `wlan*`
 * first. A pure function, so that the rule can be checked.
 *
 * The order is stable: `sortedByDescending` in Kotlin is a stable sort, so
 * among equally prioritised candidates the one earlier in the list wins,
 * not a random one.
 */
fun chooseInterfaceName(candidates: List<WifiCandidate>): String? =
    candidates
        .filter { it.hasLinkLocalV6 }
        .sortedByDescending { it.name.startsWith("wlan") }
        .firstOrNull()
        ?.name

/**
 * The first up / non-loopback interface with fe80::* (Wi-Fi `wlan*` takes priority).
 *
 * `null` — no suitable one (usually Wi-Fi is off). Enumeration errors are
 * swallowed into `null` on purpose: on this path the absence of an interface and a refusal of
 * enumeration lead to the same decision by the caller — not to bring up
 * AutoInterface.
 */
fun pickWifiInterface(): String? = runCatching {
    val candidates = NetworkInterface.getNetworkInterfaces().toList()
        .filter { it.isUp && !it.isLoopback }
        .map { nif ->
            WifiCandidate(
                name = nif.name,
                hasLinkLocalV6 = nif.inetAddresses.toList()
                    .any { it is Inet6Address && it.isLinkLocalAddress },
            )
        }
    chooseInterfaceName(candidates)
}.getOrNull()
