// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.coroutine.launchFfi
import org.min.android.store.ChatMuteStore
import org.min.android.store.ChatPinStore
import org.min.android.store.ContactStore
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chats.FeedItem

/**
 * Contact actions of [NodeViewModel] (TASK-323, the row-K pattern): the
 * device-local labels of a contact (alias, verified, TOFU ack, TTL, mute,
 * block), chat pins and mutes, the peer's PQ binding, and forgetting a
 * contact. The chat maps are the view model's; [publish] republishes them
 * into its [NodeUiState].
 */
class ContactActions internal constructor(
    private val app: MinApp,
    private val scope: CoroutineScope,
    private val state: MutableStateFlow<NodeUiState>,
    private val contactStore: ContactStore,
    private val chatPinStore: ChatPinStore,
    private val chatMuteStore: ChatMuteStore,
    private val nearbyMap: MutableMap<String, NearbyPeer>,
    private val msgMap: MutableMap<String, MutableList<ChatMsg>>,
    private val chatMap: MutableMap<String, ChatPreview>,
    private val publish: () -> Unit,
    private val nameFor: (String) -> String,
    private val loadHistory: (String) -> Unit,
) {
    // MSGR-VERIFY: reactive tick — the verified flag lives in sealed prefs
    // (not in NodeUiState); screens re-read `isContactVerified` on change.
    private val _verifyRev = MutableStateFlow(0)
    val verifyRev: StateFlow<Int> = _verifyRev.asStateFlow()

    /** `CHANNEL-S4`: a channel owner the user has as a contact. */
    fun isContact(lxmfHex: String): Boolean = contactStore.isContact(lxmfHex)

    /**
     * TASK-392: an intro card was imported (QR, NFC or a `min://intro` link);
     * the contact gets its chat row now. The name goes through [nameFor], so
     * an alias the user already set wins over the card's label. TASK-396:
     * the card also puts the address on the durable contact list, from
     * which the row comes back after a restart. [inPerson]: the card was
     * filmed off the other phone's screen, the out-of-band channel the
     * replaced `min://contact` QR scan was trusted as (MSGR-VERIFY).
     */
    fun addIntroducedChat(hash: String, inPerson: Boolean = false) {
        if (inPerson) setContactVerified(hash, true)
        addContact(hash)
        if (seedIntroducedChat(chatMap, hash, nameFor(hash), contactStore.isBlocked(hash))) {
            publish()
        }
    }

    /** TASK-396: "Add" on Nearby — a peer heard by announce joins the contacts. */
    fun addContact(hash: String) {
        contactStore.addContact(hash)
        refreshContacts()
    }

    /** Republish the durable contact list into the state. */
    internal fun refreshContacts() {
        state.update { it.copy(contacts = contactStore.contacts()) }
    }

    /** UX-B: the saved alias of the contact (for the NewChatDialog confirm). */
    fun contactName(hash: String): String? = contactStore.nameFor(hash)

    /**
     * UX-B: set/clear the alias (blank/null — remove). Updates the name in the
     * already visible chat immediately + republish, so the UI does not wait for a restart.
     */
    fun setContactName(hash: String, name: String?) {
        contactStore.setName(hash, name)
        chatMap[hash]?.let { chatMap[hash] = it.copy(name = nameFor(hash)) }
        refreshContacts()
        publish()
    }

    /** MSGR-VERIFY: out-of-band verified flag of the contact (per dest-hash). */
    fun isContactVerified(hash: String): Boolean = contactStore.isVerified(hash)

    /** MSGR-PROFILE: the peer's status from the last announce (`null` if none). */
    fun peerStatus(hash: String): String? = contactStore.cachedStatus(hash)

    /**
     * ONBOARD-PQ-BOUND-NOT-IN-UI: whether the peer's post-quantum key has been fetched.
     *
     * Reads the store directly (`NodeApi.pqBinding`, synchronous read-only) —
     * a live node is not needed, same as for `history()`. Returns `null` if the
     * identity does not exist yet (onboarding not finished) or the read failed: the header
     * then shows the link as before. Silence is more honest here than a guess —
     * "could not read" and "key not fetched" are different things, and the second
     * would make a person wait for something that will not come.
     */
    suspend fun pqBinding(hash: String): uniffi.min_ffi.PqBinding? {
        val identity = app.activeIdentity ?: return null
        // TASK-213: a store read through FFI — not on the caller's thread.
        return withContext(Dispatchers.IO) {
            runCatching {
                app.nodeRepository.pqBinding(identity, hash)
            }.getOrNull()
        }
    }

    /**
     * SEC-15 TOFU: whether confirmation is needed before sending to this contact.
     * `true` = the contact is NOT QR-verified AND the user has not yet confirmed
     * sending to them (one-time ack). A verified contact → `false` (no dialog).
     */
    fun needsUnverifiedConfirm(hash: String): Boolean =
        !contactStore.isVerified(hash) && !contactStore.unverifiedAck(hash)

    /** SEC-15: the user confirmed sending to an unverified contact. */
    fun ackUnverified(hash: String) = contactStore.setUnverifiedAck(hash, true)

    /**
     * SEC-15 TOFU: possible impersonation by name — another KNOWN contact
     * (different dest-hash) carries the same display name as [hash]. Since dest-hash
     * commits to the key (S8c), a key change = a new address ⇒ impersonation
     * looks like a twin contact with the same name. Detection is in-memory over the
     * session maps (without enumerating prefs). A hex placeholder (a contact without a
     * name) is not counted as a collision.
     */
    fun nameCollision(hash: String): Boolean {
        val target = nameFor(hash)
        if (target == hash.take(8)) return false // unnamed contact
        val others = (chatMap.keys + nearbyMap.keys + msgMap.keys).toSet() - hash
        return others.any { nameFor(it).equals(target, ignoreCase = true) }
    }

    /** MSGR-VERIFY: mark/unmark verified (sealed at rest, SEC-1c). */
    fun setContactVerified(hash: String, verified: Boolean) {
        contactStore.setVerified(hash, verified)
        _verifyRev.value++ // wake the observers (chat-header badge)
    }

    /** MSGR-EPHEMERAL E1b: per-chat TTL of "disappearing" messages in seconds (null=off). */
    fun contactTtlSeconds(hash: String): Int? = contactStore.ttlSeconds(hash)

    /** Set/clear the per-chat TTL (sealed at rest, SEC-1c; null/≤0 — off). */
    fun setContactTtlSeconds(hash: String, secs: Int?) {
        contactStore.setTtlSeconds(hash, secs)
    }

    /**
     * Unit 11: pin/unpin a feed chat by its `stableKey`
     * (1:1, group or channel — one mechanism). Writes to sealed prefs and
     * moves `state.pinnedChats`, from which the feed is recomputed.
     * Nothing goes to the network: the counterpart does not learn they were pinned.
     */
    fun setChatPinned(stableKey: String, pinned: Boolean) {
        chatPinStore.setPinned(stableKey, pinned)
        state.update {
            it.copy(
                pinnedChats = if (pinned) it.pinnedChats + stableKey
                else it.pinnedChats - stableKey,
            )
        }
    }

    /**
     * TASK-182 item 13: the "Mute notifications" setting for a group or channel, by its feed
     * key (`FeedItem.groupKey` / `FeedItem.channelKey`). Messages still
     * arrive; `MinService` skips only the missed-message notification.
     */
    fun isChatMuted(stableKey: String): Boolean = chatMuteStore.isMuted(stableKey)

    fun setChatMuted(stableKey: String, muted: Boolean) {
        chatMuteStore.setMuted(stableKey, muted)
    }

    /** MSGR-BLOCK (mute-only): whether the contact's missed-message notifications are muted. */
    fun isContactMuted(hash: String): Boolean = contactStore.isMuted(hash)

    /** Set/clear mute (sealed at rest, SEC-1c). Mute ≠ block: */
    fun setContactMuted(hash: String, muted: Boolean) {
        contactStore.setMuted(hash, muted)
    }

    /** MSGR-BLOCK: full block — ChatList hides the preview, new
     *  incoming messages are skipped in the UI (decryption still happens). */
    fun isContactBlocked(hash: String): Boolean = contactStore.isBlocked(hash)

    /** Set/clear block (sealed at rest, SEC-1c). On block — drop the
     *  existing chat from view (msgMap+chatMap) + republish.
     *  On unblock — re-load history from the store (FFI history). */
    fun setContactBlocked(hash: String, blocked: Boolean) {
        contactStore.setBlocked(hash, blocked)
        if (blocked) {
            msgMap.remove(hash)
            chatMap.remove(hash)
            state.update { it.copy(blocked = it.blocked + hash) }
            publish()
        } else {
            state.update { it.copy(blocked = it.blocked - hash) }
            loadHistory(hash) // back from the store (async, on IO)
        }
    }

    /**
     * UX-D-slice3: fully forget a contact. The Rust side
     * ([NodeApi.forgetContact]) wipes inbox/outbox/known_destinations/
     * path_table/ratchet by dest-hash; the Android side ([ContactStore.forget])
     * — all device-local labels (alias/verified/ttl/mute/block/noss).
     * The chat disappears from the feed immediately (msgMap/chatMap/nearbyMap + blocked set).
     * Idempotent; FFI fire-and-forget (log-only) — the UI is not blocked.
     */
    fun forgetContact(hash: String) {
        scope.launchFfi("forgetContact") {
            app.nodeRepository.forgetContact(hash)
        }
        contactStore.forget(hash)
        // Unit 11: pinning lives in its own store (the feed key, not the
        // dest-hash) — `ContactStore.forget` does not see it. Without this line a
        // re-added contact would come back already pinned.
        setChatPinned(FeedItem.directKey(hash), false)
        msgMap.remove(hash)
        chatMap.remove(hash)
        nearbyMap.remove(hash)
        state.update { it.copy(blocked = it.blocked - hash, contacts = contactStore.contacts()) }
        publish()
    }
}

/**
 * TASK-392: put the chat row of a freshly imported intro card into [chats],
 * the way an announce does: an empty preview, so the contact is in the feed
 * before the peer ever announces or writes. A row already there keeps its
 * last message; a blocked peer gets none. Returns whether a row was added.
 */
internal fun seedIntroducedChat(
    chats: MutableMap<String, ChatPreview>,
    hash: String,
    name: String,
    blocked: Boolean,
): Boolean {
    if (blocked || chats.containsKey(hash)) return false
    chats[hash] = ChatPreview(hash, name, "", 0L, 0)
    return true
}

/**
 * TASK-396: on start the contacts come back as chat rows, the way an
 * imported card seeds one ([seedIntroducedChat]); without this a contact
 * who never wrote was gone from the feed after a restart. Returns whether
 * any row was added.
 */
internal fun seedContactChats(
    chats: MutableMap<String, ChatPreview>,
    contacts: Set<String>,
    blocked: Set<String>,
    nameFor: (String) -> String,
): Boolean = contacts.fold(false) { added, hash ->
    seedIntroducedChat(chats, hash, nameFor(hash), hash in blocked) || added
}
