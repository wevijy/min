// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.min.android.diag.LeaveReason
import org.min.android.diag.StandLines
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.PeerLink

/** A Min node's announce interval: `DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS`. */
private const val ANNOUNCE_INTERVAL_MS = 240_000L

/** Its widest slide either way: `SELF_ANNOUNCE_JITTER_PERCENT`. */
private const val ANNOUNCE_JITTER_PERCENT = 10L

/** Widest announce gaps a neighbour still there may leave in a row. */
private const val ANNOUNCE_GAPS_TOLERATED = 2L

/**
 * TASK-406: how long a neighbour stays on Nearby after its last card, when no
 * disconnect took it off sooner.
 *
 * A Min node announces itself every 240 s ± 10 %
 * (`DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS`, `SELF_ANNOUNCE_JITTER_PERCENT`), so a
 * neighbour still there is heard again within 264 s. Two such gaps let one
 * card lost on a busy radio pass without the neighbour blinking out. A
 * neighbour that walks away leaves sooner, by its link: an AutoInterface
 * peer is dropped 22 s after its last beacon, a BLE peer when its connection
 * goes. The lifetime is the backstop for a link that stays up while its
 * owner no longer announces on it.
 */
const val NEARBY_LIFETIME_MS: Long =
    ANNOUNCE_GAPS_TOLERATED * ANNOUNCE_INTERVAL_MS * (100 + ANNOUNCE_JITTER_PERCENT) / 100

/**
 * How often the owner runs [NearbyRoster.expire]: a silent neighbour leaves
 * at most this late past its lifetime, a small slice of it.
 */
const val NEARBY_SWEEP_MS: Long = 30_000L

/**
 * TASK-473: the transports [state] has up, as the links Nearby may list: the
 * Wi-Fi and Bluetooth toggles and the TCP nodes, none while the node is off.
 */
internal fun linksUp(state: NodeUiState): Set<PeerLink> {
    if (!state.nodeRunning) return emptySet()
    return buildSet {
        if (state.wifiOn) add(PeerLink.WIFI)
        if (state.bleOn) add(PeerLink.BLE)
        if (state.activeNodes.isNotEmpty()) add(PeerLink.TCP)
    }
}

/**
 * TASK-406: who Nearby lists. Before it every verified announce heard in the
 * session was listed and stayed until the last transport stopped, so a
 * network behind a TCP node flooded the list and a neighbour who left never
 * did.
 *
 * Listed: a peer whose own card came straight over a Wi-Fi (AutoInterface)
 * or BLE link — `hops == 0`, not TCP. A relayed copy or a TCP node is not a
 * person nearby; it neither adds a peer nor takes one away. A peer leaves
 * when every link it was heard on went down or fell silent for
 * [NEARBY_LIFETIME_MS]. Nothing here goes on the wire.
 *
 * TASK-410: a relayed copy does two things more. It refreshes the links a
 * listed neighbour still has: the core passes one copy of an announce and
 * drops the rest, so when the copy through a node wins, the neighbour's own
 * card never arrives, and his link being up is what says he is still here.
 * And it keeps a *contact* as heard through the network ([farKeys]): online,
 * not nearby, until the link it came over goes down or its lifetime passes.
 * A stranger heard that way is kept nowhere (decision 2026-10-19,
 * option "a"): the list grows with the contacts, not with the network.
 *
 * TASK-821 K4: every link a listed neighbour loses is a journal line
 * ([StandLines.nearbyLeft]) with its cause, so the stand times a departure
 * from the journal instead of polling the screen.
 *
 * Not thread-safe: the owner calls it from one thread (Main in [NodeViewModel]).
 */
class NearbyRoster(private val lifetimeMs: Long = NEARBY_LIFETIME_MS) {

    /**
     * [held]: TASK-593, the link a contact was found on by the exchange of
     * tags. It sends no cards to refresh it, so it leaves with its
     * disconnect, never by the lifetime.
     */
    private class Link(val kind: PeerLink, val heardAtMs: Long, val held: Boolean = false)

    private class Heard(val name: String, val links: Map<String, Link>)

    private val heard = linkedMapOf<String, Heard>()

    /** TASK-410: contacts heard through the network, by the links they came over. */
    private val far = linkedMapOf<String, Heard>()

    /** TASK-473: the transports up now ([keepLinksOf]); a card over another one lists nothing. */
    private var linksUp: Set<PeerLink> = PeerLink.entries.toSet()

    /** The hashes listed now. */
    val keys: Set<String> get() = heard.keys

    /** The name a listed peer announced, `null` if it is not listed or was only marked by its tags. */
    fun nameOf(hash: String): String? = heard[hash]?.name?.ifEmpty { null }

    /** TASK-574: contacts whose secure session rides a live Link now. */
    private val onLink = linkedSetOf<String>()

    /**
     * TASK-410: contacts online through the network and not nearby now —
     * heard through it, or (TASK-574) on a live Link of their session.
     */
    val farKeys: Set<String> get() = (far.keys + onLink) - heard.keys

    /** Whether [hash] is nearby or a contact online through the network. */
    fun isHeard(hash: String): Boolean = hash in heard || hash in far || hash in onLink

    /**
     * TASK-574: the secure session with [hash] bound to a live Link ([up])
     * or lost it; `true` if that changed anything.
     */
    fun onSession(hash: String, up: Boolean): Boolean = if (up) onLink.add(hash) else onLink.remove(hash)

    /**
     * Lists or refreshes the announcer when this copy came straight from it;
     * otherwise refreshes the links it is listed on and, for a contact
     * ([isContact]), keeps it as heard through the network.
     */
    fun onAnnounce(ev: NodeEvent.AnnounceReceived, name: String, nowMs: Long, isContact: Boolean = false) {
        // TASK-473: the old node's last card, read after the switch that stopped it.
        if (ev.link !in linksUp) return
        val hash = ev.destinationHashHex
        val link = linkKey(ev.heardFrom) to Link(ev.link, nowMs)
        // TASK-593: a stranger next to the phone is counted, not listed.
        if (ev.hops.toInt() == 0 && ev.link != PeerLink.TCP) {
            if (isContact) heard[hash] = Heard(name, heard[hash]?.links.orEmpty() + link)
            return
        }
        heard[hash]?.let { h -> heard[hash] = Heard(h.name, h.links.mapValues { (_, l) -> Link(l.kind, nowMs) }) }
        if (isContact) far[hash] = Heard(name, far[hash]?.links.orEmpty() + link)
    }

    /**
     * TASK-593: the neighbour at [addr] is the contact [hash], as their
     * exchange of tags showed; listed until that link goes down. Tags carry
     * no name: a peer never heard by an announce is listed with an empty one.
     */
    fun onContactNearby(hash: String, addr: String, link: PeerLink, nowMs: Long) {
        if (link !in linksUp || link == PeerLink.TCP) return
        val entry = linkKey(addr) to Link(link, nowMs, held = true)
        heard[hash] = Heard(heard[hash]?.name.orEmpty(), heard[hash]?.links.orEmpty() + entry)
    }

    /**
     * TASK-854: the neighbour at [addr] no longer shows the pair with the
     * contact [hash] (a delete or block on its side), though the link stays;
     * the contact loses that link. `true` if the list changed.
     */
    fun onContactNotNearby(hash: String, addr: String, nowMs: Long = System.currentTimeMillis()): Boolean {
        val h = heard[hash] ?: return false
        val key = linkKey(addr)
        val gone = h.links[key] ?: return false
        val kept = h.links - key
        if (kept.isEmpty()) heard.remove(hash) else heard[hash] = Heard(h.name, kept)
        StandLines.nearbyLeft(hash, gone.kind, LeaveReason.UNPAIRED, nowMs - gone.heardAtMs, kept.size)
        return true
    }

    /** A transport link went down; `true` if a listed or far peer lost it. */
    fun onDisconnected(addr: String, nowMs: Long = System.currentTimeMillis()): Boolean =
        dropLinks(LeaveReason.DISCONNECT, nowMs) { key, _ -> key == linkKey(addr) }

    /** Drops links not heard for the lifetime; `true` if the list changed. */
    fun expire(nowMs: Long): Boolean =
        dropLinks(LeaveReason.LIFETIME, nowMs) { _, link -> !link.held && nowMs - link.heardAtMs >= lifetimeMs }

    fun remove(hash: String) {
        heard.remove(hash)
        far.remove(hash)
        onLink.remove(hash)
    }

    fun clear() {
        heard.clear()
        far.clear()
        onLink.clear()
    }

    /**
     * TASK-473: the transports up now are [up]. A stopped transport sends no
     * disconnects, so its links leave here at once instead of by the
     * lifetime; `true` if the list changed.
     */
    fun keepLinksOf(up: Set<PeerLink>, nowMs: Long = System.currentTimeMillis()): Boolean {
        linksUp = up
        return dropLinks(LeaveReason.TRANSPORT_OFF, nowMs) { _, link -> link.kind !in up }
    }

    /** The listed peers, each with its links, Wi-Fi first. */
    fun peers(): List<NearbyPeer> = heard.map { (hash, h) ->
        NearbyPeer(
            hash,
            h.name,
            h.links.values.map { it.kind }.distinct().sortedBy { LINK_ORDER.indexOf(it) },
            h.links.keys,
        )
    }

    private fun dropLinks(reason: LeaveReason, nowMs: Long, gone: (String, Link) -> Boolean): Boolean {
        val nearby = dropLinks(heard, gone) { hash, link, left ->
            StandLines.nearbyLeft(hash, link.kind, reason, nowMs - link.heardAtMs, left)
        }
        return nearby or dropLinks(far, gone) { _, _, _ -> }
    }

    /** [dropped] hears each link that goes, with the links its peer keeps. */
    private fun dropLinks(
        from: MutableMap<String, Heard>,
        gone: (String, Link) -> Boolean,
        dropped: (hash: String, link: Link, linksLeft: Int) -> Unit,
    ): Boolean {
        var changed = false
        val each = from.entries.iterator()
        while (each.hasNext()) {
            val entry = each.next()
            val hash = entry.key
            val links = entry.value.links
            val kept = links.filterNot { (key, link) -> gone(key, link) }
            if (kept.size == links.size) continue
            changed = true
            if (kept.isEmpty()) each.remove() else entry.setValue(Heard(entry.value.name, kept))
            links.forEach { (key, link) -> if (key !in kept) dropped(hash, link, kept.size) }
        }
        return changed
    }

    private companion object {
        val LINK_ORDER = listOf(PeerLink.WIFI, PeerLink.BLE)

        /** A Wi-Fi link is matched by its address without the scope: [peerLinkKey]. */
        fun linkKey(addr: String): String = peerLinkKey(addr)
    }
}
