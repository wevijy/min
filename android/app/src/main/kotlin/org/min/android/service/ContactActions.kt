// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.di.AppContainer
import org.min.android.store.ChatMuteStore
import org.min.android.store.ChatPinStore
import org.min.android.store.ContactPhotoStore
import org.min.android.store.ContactStore
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chats.FeedItem
import org.min.android.ui.nfc.CardSource
import timber.log.Timber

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
    private val nearbyRoster: NearbyRoster,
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
     * what else the import writes depends on [source]
     * ([recordIntroducedContact]); a link gets the row only, and only once
     * the user confirms "Add …?" (TASK-414), together with [addContact].
     */
    fun addIntroducedChat(hash: String, source: CardSource) {
        if (recordIntroducedContact(contactStore, hash, source)) _verifyRev.value++
        refreshContacts()
        val seeded = seedIntroducedChat(chatMap, hash, nameFor(hash), contactStore.isBlocked(hash))
        // TASK-572: a row already there takes the contact's name now.
        if (seeded || renameShownChat(chatMap, hash, nameFor(hash))) publish()
    }

    /** TASK-396: "Add" on Nearby — a peer heard by announce joins the contacts. */
    fun addContact(hash: String) {
        contactStore.addContact(hash)
        refreshContacts()
        // TASK-572: its chat row is named at once, not after a restart.
        if (renameShownChat(chatMap, hash, nameFor(hash))) publish()
    }

    /** Republish the durable contact list into the state. */
    internal fun refreshContacts() {
        state.update { it.copy(contacts = contactStore.contacts()) }
    }

    /** UX-B: the saved alias of the contact (for the NewChatDialog confirm). */
    fun contactName(hash: String): String? = contactStore.nameFor(hash)

    /** TASK-631: the alias, else the name its card or announce carried. */
    fun shownName(hash: String): String? = contactStore.displayName(hash)

    /**
     * TASK-632: the name a saved contact is shown by — `""` when it has none —
     * and `null` for anybody who is not a contact. The link sheet names a saved
     * contact by it, not by the name the link's card carries.
     */
    fun knownAs(hash: String): String? = if (isContact(hash)) shownName(hash).orEmpty() else null

    /**
     * UX-B: set/clear the alias (blank/null — remove). Updates the name in the
     * already visible chat immediately + republish, so the UI does not wait for a restart.
     */
    fun setContactName(hash: String, name: String?) {
        contactStore.setName(hash, name)
        renameShownChat(chatMap, hash, nameFor(hash))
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
     * TASK-691: when this device last heard [hash] — its announce or its
     * keys (`NodeApi.peerLastHeardMs`, a store read); `null` when never, or
     * when the read failed. The chat header says "seen N ago" from it, never
     * from the last message, which may be one's own.
     */
    suspend fun peerLastHeardMs(hash: String): Long? {
        val identity = app.activeIdentity ?: return null
        val heard = withContext(Dispatchers.IO) {
            runCatching { app.nodeRepository.peerLastHeardMs(identity, hash) }.getOrNull()
        }
        return heardAfterCard(heard, contactStore.cardImportedAt(hash))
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
        val others = (chatMap.keys + nearbyRoster.keys + msgMap.keys).toSet() - hash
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

    /** TASK-691: the "not verified" strip of [hash]'s chat was closed (sealed at rest). */
    fun isTrustBannerClosed(hash: String): Boolean = contactStore.isTrustBannerClosed(hash)

    /** TASK-691: close the "not verified" strip of [hash]'s chat for good. */
    fun closeTrustBanner(hash: String) {
        contactStore.closeTrustBanner(hash)
    }

    /** Set/clear mute (sealed at rest, SEC-1c). Mute ≠ block: */
    fun setContactMuted(hash: String, muted: Boolean) {
        contactStore.setMuted(hash, muted)
    }

    /** MSGR-BLOCK: full block — ChatList hides the preview, new
     *  incoming messages are skipped in the UI (decryption still happens). */
    fun isContactBlocked(hash: String): Boolean = contactStore.isBlocked(hash)

    /** Set/clear block (sealed at rest, SEC-1c). On block — drop the
     *  existing chat from view (msgMap+chatMap) + republish, and (TASK-593)
     *  have the core erase the pair's meeting secret: the contact no longer
     *  finds this phone nearby or on the network. Unblocking brings no secret
     *  back; the two exchange cards anew.
     *  On unblock — re-load history from the store (FFI history). */
    fun setContactBlocked(hash: String, blocked: Boolean) {
        contactStore.setBlocked(hash, blocked)
        if (blocked) {
            val identity = app.activeIdentity
            scope.launch(Dispatchers.IO) {
                runCatching {
                    app.nodeRepository.blockContact(checkNotNull(identity) { "no identity" }, hash)
                }.onFailure { e ->
                    Timber.w(e, "blockContact failed")
                    state.update { it.copy(error = newerAppNotice(e, R.string.err_block_contact)) }
                }
            }
            nearbyRoster.remove(hash)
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
     * TASK-581: accept the request of [hash]: the core takes its mark off
     * (its files follow the download policy from now on), it joins the
     * contacts, and its chat moves into Chats with what it wrote. A refusal
     * (a locked key) leaves the request where it is and says so.
     */
    fun acceptRequest(hash: String) {
        val identity = app.activeIdentity
        scope.launch(Dispatchers.IO) {
            runCatching {
                app.nodeRepository.acceptContactRequest(checkNotNull(identity) { "no identity" }, hash)
            }.onSuccess {
                withContext(Dispatchers.Main) {
                    contactStore.addContact(hash)
                    refreshContacts()
                    AppContainer.requests.settle(hash)
                    if (renameShownChat(chatMap, hash, nameFor(hash))) publish()
                }
            }.onFailure { e ->
                Timber.w(e, "acceptContactRequest failed")
                state.update { it.copy(error = newerAppNotice(e, R.string.err_request_accept)) }
            }
        }
    }

    /**
     * TASK-581: decline the request of [hash], silently: the pair and what
     * it wrote are erased, as [forgetContact] does; the asker is told nothing.
     */
    fun declineRequest(hash: String) {
        AppContainer.requests.settle(hash)
        forgetContact(hash)
    }

    /** TASK-581: block the asker of [hash]: as [setContactBlocked]. */
    fun blockRequest(hash: String) {
        AppContainer.requests.settle(hash)
        setContactBlocked(hash, true)
    }

    /**
     * UX-D-slice3: fully forget a contact. The Rust side
     * ([NodeApi.forgetContact]) wipes inbox/outbox/known_destinations/
     * path_table/ratchet by dest-hash; the Android side ([ContactStore.forget])
     * — all device-local labels (alias/verified/ttl/mute/block/noss).
     * The chat disappears from the feed immediately (msgMap/chatMap/nearbyRoster + blocked set).
     * Idempotent; the UI is not blocked. TASK-492 (1): with no node running
     * the core erases store-direct; a refusal (a locked key) is shown, as the
     * node's own refusal is (TASK-274), instead of only logged.
     */
    fun forgetContact(hash: String) {
        val identity = app.activeIdentity
        scope.launch(Dispatchers.IO) {
            runCatching {
                app.nodeRepository.forgetContact(checkNotNull(identity) { "no identity" }, hash)
            }.onFailure { e ->
                Timber.w(e, "forgetContact failed")
                state.update { it.copy(error = newerAppNotice(e, R.string.err_forget_contact)) }
            }
        }
        contactStore.forget(hash)
        // TASK-402: the contact's full photo goes with it.
        scope.launch(Dispatchers.IO) { ContactPhotoStore.of(app).remove(hash) }
        state.update { it.copy(peerPhotos = it.peerPhotos - hash, peerLargePhotos = it.peerLargePhotos - hash) }
        // Unit 11: pinning lives in its own store (the feed key, not the
        // dest-hash) — `ContactStore.forget` does not see it. Without this line a
        // re-added contact would come back already pinned.
        setChatPinned(FeedItem.directKey(hash), false)
        msgMap.remove(hash)
        chatMap.remove(hash)
        nearbyRoster.remove(hash)
        state.update { it.copy(blocked = it.blocked - hash, contacts = contactStore.contacts()) }
        publish()
    }
}

/**
 * TASK-396 follow-up (security review of `4168b265`): the store half of a
 * card import. The contact list feeds trust elsewhere (channel discovery
 * shows a contact's channels without "strangers"), so only an in-person
 * import puts the address there and marks it verified: a camera scan the
 * user started ([CardSource.CAMERA], as the old `min://contact` scan was) or
 * an NFC tap (decision 2026-10-19, TASK-398). A link writes nothing;
 * the user's "Add to contacts" does, and it never verifies.
 * Returns whether the verified flag was set.
 *
 * TASK-860: the open request of [hash] leaves [requests] with any source —
 * the core accepted it as it took the card in.
 */
internal fun recordIntroducedContact(
    store: ContactStore,
    hash: String,
    source: CardSource,
    requests: ContactRequests = AppContainer.requests,
): Boolean {
    requests.settle(hash)
    if (source == CardSource.LINK) return false
    store.addContact(hash)
    store.setVerified(hash, true)
    return true
}

/**
 * TASK-392: put the chat row of a freshly imported intro card into [chats],
 * the way an announce does: an empty preview, so the contact is in the feed
 * before the peer ever announces or writes. A row already there keeps its
 * last message; a blocked peer gets none. Returns whether a row was added.
 */
/**
 * TASK-572: name the chat row of [hash] [name], keeping what it shows of the
 * conversation; whether the row changed. The list holds the name a row was
 * born with, so a contact added while the app runs — "Add" on Nearby, a
 * card, an accepted request — stayed a hex prefix until a restart.
 */
internal fun renameShownChat(chats: MutableMap<String, ChatPreview>, hash: String, name: String): Boolean {
    val row = chats[hash] ?: return false
    if (row.name == name) return false
    chats[hash] = row.copy(name = name)
    return true
}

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
 * TASK-631: who is blocked when the UI starts — the peers of the history and
 * the contacts on the list alike. From the history alone a contact blocked
 * before it ever wrote fell out of «Blocked» at the next start, with nothing
 * left to unblock it, and came back to «Contacts» named by its address.
 */
internal fun blockedAtLoad(
    historyPeers: Iterable<String>,
    contacts: Iterable<String>,
    isBlocked: (String) -> Boolean,
): Set<String> = (historyPeers.asSequence() + contacts.asSequence()).filter(isBlocked).toSet()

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

/**
 * TASK-691: [heardMs] as a sign of the peer, or `null`. Importing a card
 * stamps the peer's row "heard now" (`intro_card_import`), so a time at or
 * before the last import ([cardImportedAtMs]) is the card, not the peer: the
 * header would say "online 1 min ago" of somebody never heard.
 */
internal fun heardAfterCard(heardMs: Long?, cardImportedAtMs: Long?): Long? =
    heardMs?.takeIf { cardImportedAtMs == null || it > cardImportedAtMs }
