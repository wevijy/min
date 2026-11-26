// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.min.android.di.AppContainer
import org.min.android.store.ContactStore
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import uniffi.min_ffi.NodeEvent

/**
 * TASK-581: the requests for a conversation not accepted yet — whoever took
 * one of this phone's cards without being its contact. One holder for the
 * service, which silences their notifications, and the screens, which keep
 * their chats out of the list and show them under "Want to add you".
 *
 * Filled from the store once ([load]; the core's `contact_requests`) and
 * from `NodeEvent.ContactRequest` after; [settle] takes a peer off when the
 * user accepts, declines or blocks it. Hashes are lower-case hex.
 */
class ContactRequests {
    private val _peers = MutableStateFlow<Set<String>>(emptySet())

    /** The open requests. */
    val peers: StateFlow<Set<String>> = _peers.asStateFlow()

    @Volatile
    private var loaded = false

    /** Whether [hash] is an open request. */
    fun isRequest(hash: String): Boolean = hash.lowercase() in _peers.value

    /** A node event: a new request joins. */
    fun onEvent(ev: NodeEvent) {
        if (ev is NodeEvent.ContactRequest) _peers.update { it + ev.destHex.lowercase() }
    }

    /**
     * Reads the open requests with [read] once; a read that throws (a locked
     * store) is tried again at the next call.
     */
    fun load(read: () -> List<String>) {
        if (loaded) return
        val stored = runCatching(read).getOrNull() ?: return
        _peers.update { it + stored.map(String::lowercase) }
        loaded = true
    }

    /** [hash] was accepted, declined or blocked: no request any more. */
    fun settle(hash: String) {
        _peers.update { it - hash.lowercase() }
    }

    /**
     * Another identity is active: the set was the previous one's. Emptied,
     * and read from the new identity's store at the next [load].
     */
    fun reset() {
        loaded = false
        _peers.value = emptySet()
    }
}

/**
 * TASK-581: [chats] without the open [requests], and a row for each request
 * with its first received message, oldest first. A request that wrote
 * nothing yet comes last with an empty text — the Contacts tab counts it,
 * so the section shows it.
 */
internal fun splitRequests(
    chats: Collection<ChatPreview>,
    messages: Map<String, List<ChatMsg>>,
    requests: Set<String>,
    nameFor: (String) -> String,
): Pair<List<ChatPreview>, List<RequestRow>> {
    if (requests.isEmpty()) return chats.toList() to emptyList()
    val kept = chats.filter { it.peerHashHex.lowercase() !in requests }
    val byHash = messages.entries.associate { (hash, list) -> hash.lowercase() to (hash to list) }
    val rows = requests
        .map { peer ->
            val (hash, list) = byHash[peer] ?: (peer to emptyList())
            val first = list.filter { !it.mine }.minByOrNull { it.timeMs }
            (first?.timeMs ?: Long.MAX_VALUE) to RequestRow(hash, nameFor(hash), first?.text.orEmpty())
        }
        .sortedWith(compareBy({ it.first }, { it.second.hash }))
        .map { it.second }
    return kept to rows
}

/**
 * TASK-619: keep the profile [ev] brought for a contact or an open request
 * ([ContactStore.keepProfile]); anyone else's is not written — what a
 * stranger calls itself does not reach the disk (TASK-593) — nor a blocked
 * contact's. `true` when it was kept.
 */
internal fun keepPeerProfile(contacts: ContactStore, ev: NodeEvent.ProfileReceived): Boolean {
    val peer = ev.peerHashHex
    if (contacts.isBlocked(peer)) return false
    if (!contacts.isContact(peer) && !AppContainer.requests.isRequest(peer)) return false
    return contacts.keepProfile(peer, ev.name, ev.status, ev.sentAtMs)
}

