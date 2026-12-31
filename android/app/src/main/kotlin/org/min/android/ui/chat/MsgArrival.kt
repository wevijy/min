// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import org.min.android.R
import uniffi.min_ffi.MessageArrival
import uniffi.min_ffi.PeerLink

/** TASK-812: the interface an incoming message came over, as this phone saw it. */
enum class ArrivalVia { BLUETOOTH, WIFI, INTERNET }

/**
 * TASK-812 (decided 2026-12-16): how an incoming message reached this phone —
 * the interface and how many relays it went through ([hops] `0` = straight
 * from the sender's phone). Kept on the phone only, sealed at rest by the
 * core; "Message details" says it to everyone, not only in a debug
 * build. [mailNode]: a mail (storage) node handed it over, so [hops] count
 * to that node and the line says "from the node that kept it" instead.
 */
@Immutable
data class MsgArrival(val via: ArrivalVia, val hops: Int, val mailNode: Boolean = false)

/** The core's record of an arrival, as the chat keeps it. */
internal fun MessageArrival.toUi(): MsgArrival = MsgArrival(
    via = when (link) {
        PeerLink.BLE -> ArrivalVia.BLUETOOTH
        PeerLink.WIFI -> ArrivalVia.WIFI
        PeerLink.TCP -> ArrivalVia.INTERNET
    },
    hops = hops.toInt(),
    mailNode = mailNode,
)

/** "Wi-Fi, 1 relay", "Bluetooth, directly", "Internet, from the node that kept it". */
@Composable
internal fun arrivalText(arrival: MsgArrival): String {
    val via = stringResource(
        when (arrival.via) {
            ArrivalVia.BLUETOOTH -> R.string.msg_arrival_ble
            ArrivalVia.WIFI -> R.string.msg_arrival_wifi
            ArrivalVia.INTERNET -> R.string.msg_arrival_internet
        },
    )
    val path = when {
        arrival.mailNode -> stringResource(R.string.msg_arrival_mail_node)
        arrival.hops == 0 -> stringResource(R.string.msg_arrival_direct)
        else -> pluralStringResource(R.plurals.msg_arrival_hops, arrival.hops, arrival.hops)
    }
    return stringResource(R.string.msg_arrival_line, via, path)
}
