// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import java.text.Collator
import org.min.android.service.NearbyPeer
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

/** Heard peers: those already in contacts and the rest ("Not in contacts"). */
data class NearbySplit(val contacts: List<NearbyPeer>, val strangers: List<NearbyPeer>)

private val collator: Collator = Collator.getInstance().apply { strength = Collator.PRIMARY }
private val byName: Comparator<String> = Comparator { a, b -> collator.compare(a, b) }

fun splitNearby(nearby: List<NearbyPeer>, contacts: Set<String>): NearbySplit {
    val sorted = nearby.sortedWith(compareBy(byName) { it.name })
    val (known, strangers) = sorted.partition { it.hashHex in contacts }
    return NearbySplit(known, strangers)
}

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
