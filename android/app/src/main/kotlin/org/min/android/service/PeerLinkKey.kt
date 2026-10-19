// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/**
 * TASK-410: the key that names one transport link across its connect and its
 * disconnect.
 *
 * AutoInterface connects a peer with the scope id of its interface
 * (`udp://[fe80::1%3]`) and reports it gone with scope 0
 * (`udp://[fe80::1%0]`): the peer has already left its table
 * (`min_transport::transport`). A Wi-Fi link is therefore matched by its
 * address without the scope; TCP and BLE addresses are their own key.
 */
internal fun peerLinkKey(addr: String): String =
    if (addr.startsWith("udp://")) addr.replace(SCOPE_ID, "") else addr

/** These addresses without the ones on the link [gone] names. */
internal fun Set<String>.withoutLink(gone: String): Set<String> {
    val key = peerLinkKey(gone)
    return filterNotTo(LinkedHashSet()) { peerLinkKey(it) == key }
}

private val SCOPE_ID = Regex("%[^\\]]*")
