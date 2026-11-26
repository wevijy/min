// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.annotation.StringRes
import java.text.Collator
import org.min.android.R
import org.min.android.service.BleBlocker
import org.min.android.service.NearbyPeer
import org.min.android.service.peerLinkKey
import org.min.android.ui.chat.ChatPreview
import uniffi.min_ffi.PeerLink

/**
 * TASK-396: the pure logic of the Nearby tab, kept off the composables so
 * the plain JVM can test it.
 */

/** Where a contact is right now, as far as this phone knows. */
sealed interface Presence {
    /** A direct neighbour now (TASK-406), over these [links]. */
    data class Near(val links: List<PeerLink>) : Presence

    /** Not heard; [lastMs] is the last chat activity, `0` for none. */
    data class Away(val lastMs: Long) : Presence

    /** TASK-410: online, heard only through a node or over several hops. */
    data object Far : Presence
}

/**
 * Where contact [hash] is: nearby beats online through the network, which
 * beats away since [lastMs]. The Contacts pane and the chat header both read it.
 */
fun presenceOf(hash: String, nearby: List<NearbyPeer>, far: Set<String>, lastMs: Long): Presence =
    nearby.firstOrNull { it.hashHex == hash }?.let { Presence.Near(it.links) }
        ?: if (hash in far) Presence.Far else Presence.Away(lastMs)

/** One row of the Contacts pane. */
data class ContactRow(val hash: String, val name: String, val presence: Presence)

/**
 * TASK-593: who is next to the phone — the contacts, by name, and how many
 * other Min devices: a stranger is counted, never listed.
 */
data class NearbySplit(val contacts: List<NearbyPeer>, val strangers: Int)

private val collator: Collator = Collator.getInstance().apply { strength = Collator.PRIMARY }
private val byName: Comparator<String> = Comparator { a, b -> collator.compare(a, b) }

/**
 * TASK-593: [nearby] narrowed to [contacts] but not [blocked], by name, and
 * the strangers among [links] — the transport links up now, in the
 * `PeerConnected` format: every Wi-Fi or Bluetooth neighbour no contact
 * was found on. A TCP link is a server, not a device in the room.
 */
fun splitNearby(
    nearby: List<NearbyPeer>,
    contacts: Set<String>,
    blocked: Set<String> = emptySet(),
    links: Set<String> = emptySet(),
): NearbySplit {
    val known = nearby
        .filter { it.hashHex in contacts && it.hashHex !in blocked }
        .sortedWith(compareBy(byName) { it.name })
    val onContacts = known.flatMap { it.linkKeys }.toSet()
    val strangers = links.count { !it.startsWith(TCP_LINK) && peerLinkKey(it) !in onContacts }
    return NearbySplit(known, strangers)
}

/** The scheme a TCP link's address starts with (`fmt_transport_addr`). */
private const val TCP_LINK = "tcp://"

/**
 * The Contacts pane: every contact but the blocked ones, alphabetical. The
 * name comes from the chat row (alias, card or announce name), then from a
 * live announce, then the address prefix — the same order the feed uses.
 * [query] matches any part of the name, case and surrounding blanks ignored.
 * [far] are the contacts heard only through the network (TASK-410).
 */
fun contactRows(
    contacts: Set<String>,
    blocked: Set<String>,
    nearby: List<NearbyPeer>,
    far: Set<String>,
    chats: List<ChatPreview>,
    query: String,
): List<ContactRow> {
    val heard = nearby.associateBy { it.hashHex }
    val rows = chats.associateBy { it.peerHashHex }
    val needle = query.trim()
    return (contacts - blocked)
        .map { hash ->
            val row = rows[hash]
            ContactRow(
                hash = hash,
                name = row?.name ?: heard[hash]?.name ?: hash.take(8),
                presence = presenceOf(hash, nearby, far, row?.lastMs ?: 0L),
            )
        }
        .filter { needle.isEmpty() || it.name.contains(needle, ignoreCase = true) }
        .sortedWith(compareBy(byName) { it.name })
}

/** The address as people read it aloud: the first three groups of four. */
fun shortId(hash: String): String = hash.take(12).chunked(4).joinToString(" ")

/** TASK-454: what a transport pill of the search card shows. */
enum class PillState {
    /** On in Min and running. */
    ON,

    /** Off in Min. */
    OFF,

    /** On in Min, but the radio cannot run (Bluetooth only); see [SearchHeroModel.bleBlocker]. */
    DOWN,
}

/** TASK-454: the line under the search card's title. */
sealed interface HeroHint {
    /** Both transports are off: ask to turn one on. */
    data object Off : HeroHint

    /** Something listens: a newcomer shows up on their own. */
    data object Searching : HeroHint

    /** Bluetooth is on but [blocker] stops it; [viaWifi] — Wi-Fi still searches. */
    data class BleDown(val blocker: BleBlocker, val viaWifi: Boolean) : HeroHint
}

/**
 * TASK-454: the search card of the Nearby tab. [bleBlocker] is set only
 * while [ble] is [PillState.DOWN].
 */
data class SearchHeroModel(
    val wifi: PillState,
    val ble: PillState,
    val hint: HeroHint,
    val bleBlocker: BleBlocker? = null,
) {
    /** Both transports are off in Min. */
    val off: Boolean get() = wifi == PillState.OFF && ble == PillState.OFF

    /** Some radio actually listens: the radar is lit. */
    val searching: Boolean get() = wifi == PillState.ON || ble == PillState.ON

    /**
     * A tap on the Bluetooth pill removes [bleBlocker] rather than switching;
     * nothing removes a missing adapter, so that tap switches.
     */
    val bleFixable: Boolean get() = bleBlocker != null && bleBlocker != BleBlocker.NO_ADAPTER
}

/**
 * TASK-576 (decided 2026-11-26: "the icon lit is on, unlit is off"): whether a
 * pill writes its state after its name. On and off are told by the fill;
 * only "not working" is written. The state is spoken in every case.
 */
fun pillWritesState(state: PillState): Boolean = state == PillState.DOWN

/** The state half of a pill's text: "on", "off", "not working". */
@StringRes
fun pillStateText(state: PillState): Int = when (state) {
    PillState.ON -> R.string.nearby_pill_on
    PillState.OFF -> R.string.nearby_pill_off
    PillState.DOWN -> R.string.nearby_pill_down
}

/**
 * The search card for the transport toggles and [bleBlocker], what stops
 * the BLE radio (ignored while [bleOn] is false).
 */
fun searchHero(wifiOn: Boolean, bleOn: Boolean, bleBlocker: BleBlocker?): SearchHeroModel {
    val wifi = if (wifiOn) PillState.ON else PillState.OFF
    val blocker = bleBlocker?.takeIf { bleOn }
    val ble = when {
        !bleOn -> PillState.OFF
        blocker != null -> PillState.DOWN
        else -> PillState.ON
    }
    val hint = when {
        blocker != null -> HeroHint.BleDown(blocker, viaWifi = wifiOn)
        !wifiOn && !bleOn -> HeroHint.Off
        else -> HeroHint.Searching
    }
    return SearchHeroModel(wifi, ble, hint, blocker)
}
