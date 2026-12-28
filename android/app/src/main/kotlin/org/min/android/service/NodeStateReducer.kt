// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.min.android.R
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.chat.PreviewLabels
import org.min.android.ui.chat.ReplyTarget
import org.min.android.ui.chat.asReplyTarget
import org.min.android.ui.chat.indexOfReplyTarget
import org.min.android.ui.chat.previewText
import org.min.android.ui.chat.sendFailureOf
import org.min.android.ui.chat.toUi
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.ReactionSide
import uniffi.min_ffi.SendStatus

/**
 * DEBT-3: the pure core of the state transition of [NodeViewModel].
 *
 * `reduce(state, event, nowMs) -> NodeUiState` (RORO) — deterministic,
 * free of Android dependencies, testable without constructing a ViewModel.
 *
 * Boundary (deliberately partial — behaviour is preserved 1:1):
 *  - ONLY events whose effect is a transition of the fields of
 *    [NodeUiState] (running/secureSessions/sendProgress/receiveProgress/
 *    channelPosts/groupBlocked/…). For unhandled events [reduce]
 *    returns `state` unchanged — their inline branches stay in
 *    [NodeViewModel.reduce] (FFI/store/notifications/coroutines).
 *  - Chat messages are stored in `NodeViewModel` as a mutable `msgMap`
 *    (`Map<peer, MutableList<ChatMsg>>`), outside [NodeUiState]. Therefore
 *    list-mutating events (LxmfReceived/SendReceipt-list-patch/Reaction/
 *    Read/Edit/Delete/Typing/Screenshot/Announce) do NOT go through
 *    [reduce]. Their pure find-and-copy logic is moved here as separate
 *    pure functions ([applyReadReceipt]/[applyEdit]/
 *    [applyDelete]/[applyReaction]) — the ViewModel calls them, behaviour is
 *    identical, and the tests hit them directly.
 *
 * `nowMs` is injected (rather than `System.currentTimeMillis()` inside),
 * so that the transition stays a pure function and is deterministically testable.
 */
object NodeStateReducer {

    /**
     * Pure transition for events that affect only the [NodeUiState] fields.
     * Unhandled variants return `state` unchanged (they are handled
     * inline in [NodeViewModel.reduce] because of side effects / mutable lists).
     */
    fun reduce(state: NodeUiState, event: NodeEvent, nowMs: Long): NodeUiState =
        when (event) {
            // TASK-428: the set of links lives in the service ([LivePeers]); a
            // set kept here from events alone outlived a stopped node.
            is NodeEvent.PeerConnected -> state.copy(running = true)

            is NodeEvent.ResourceSendProgress ->
                state.copy(sendProgress = state.sendProgress + (event.sendId to event.progress))

            is NodeEvent.ResourceReceiveProgress -> {
                // MSGR-ATTACH-progress-rx: progress >= 1.0 → the next
                // LxmfReceived will bring the payload; the placeholder is no longer needed.
                val cur = state.receiveProgress
                val next = if (event.progress >= 1.0f) {
                    cur - event.rhashHex
                } else {
                    cur + (event.rhashHex to event.progress)
                }
                state.copy(receiveProgress = next)
            }

            is NodeEvent.SecureSessionEstablished ->
                state.copy(
                    secureSessions = state.secureSessions + event.destHex,
                    securePending = state.securePending - event.destHex,
                )

            is NodeEvent.PqBundleBound ->
                state.copy(pqBoundPeers = state.pqBoundPeers + event.destHex)

            is NodeEvent.ContactCardTaken ->
                state.copy(cardTakenPeers = state.cardTakenPeers + event.destHex)

            // TASK-545, field 2026-11-01: only a session the person asked for
            // is reported; the node's own retries for a queued message fail
            // quietly, or an offline contact repeats the error every 10–20 s.
            is NodeEvent.SecureSessionFailed ->
                if (event.destHex in state.securePending) {
                    state.copy(
                        securePending = state.securePending - event.destHex,
                        // TASK-190: plain words; the core's reason is logged by the VM.
                        error = R.string.err_secure_session,
                    )
                } else {
                    state
                }

            is NodeEvent.ChannelPostReceived -> {
                // UI-3: append to posts for this roster (live-only).
                val cur = state.channelPosts[event.rosterIdHex] ?: emptyList()
                val post = ChannelPost(
                    id = "cp-${event.timestampUnix}-${event.sourceHashHex.take(8)}-${cur.size}",
                    rosterIdHex = event.rosterIdHex,
                    sourceHashHex = event.sourceHashHex,
                    timestampUnix = event.timestampUnix,
                    content = event.content,
                    // TASK-511: the stored time, as the hydrated history shows.
                    timeMs = event.receivedAtMs,
                    relayedFromHex = event.relayedFromHex,
                )
                state.copy(
                    channelPosts = state.channelPosts + (event.rosterIdHex to (cur + post)),
                )
            }

            is NodeEvent.GroupMemberBlocked -> {
                // F10 S2: incremental add into the blocked set (idempotent, Set semantics).
                val gid = event.groupIdHex.lowercase()
                val member = event.memberDestHashHex.lowercase()
                val current = state.groupBlocked[gid] ?: emptySet()
                state.copy(groupBlocked = state.groupBlocked + (gid to current + member))
            }

            is NodeEvent.GroupMemberUnblocked -> {
                val gid = event.groupIdHex.lowercase()
                val member = event.memberDestHashHex.lowercase()
                val current = state.groupBlocked[gid] ?: return state
                val updated = current - member
                val map = state.groupBlocked.toMutableMap()
                if (updated.isEmpty()) map.remove(gid) else map[gid] = updated
                state.copy(groupBlocked = map)
            }

            else -> state
        }

    /**
     * MSGR-ATTACH-progress: on the final Delivered/Failed remove the send-progress
     * record. A pure slice of [NodeEvent.SendReceipt] (the patch of the msgMap list
     * itself stays in the ViewModel). For non-final statuses — a no-op.
     */
    /**
     * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: settle one of our invite sends.
     * The core reports an invite as `Sending` once it is on the secure link or
     * `Failed` with a reason; either ends the wait and raises a notice.
     * Receipts of other sends, and non-final statuses, leave the state as is.
     */
    fun applyRosterInviteReceipt(state: NodeUiState, event: NodeEvent.SendReceipt): NodeUiState {
        val rosterIdHex = state.rosterInviteSends[event.sendId] ?: return state
        val failedReason = when (val status = event.status) {
            is SendStatus.Failed -> status.reason.name
            is SendStatus.Sending, is SendStatus.Delivered -> null
            else -> return state
        }
        return state.copy(
            rosterInviteSends = state.rosterInviteSends - event.sendId,
            rosterInviteNotice = RosterInviteNotice(rosterIdHex, failedReason),
        )
    }

    /**
     * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: queue a pushed invite prompt, at
     * most one per roster: an owner who taps "invite" twice must not make the
     * contact answer twice.
     */
    fun applyRosterInviteReceived(
        state: NodeUiState,
        event: NodeEvent.RosterInviteReceived,
    ): NodeUiState =
        if (state.pendingRosterInvites.any { it.rosterIdHex == event.rosterIdHex }) {
            state
        } else {
            state.copy(
                pendingRosterInvites = state.pendingRosterInvites +
                    PendingRosterInvite(event.rosterIdHex, event.name, event.policy, event.inviteBytes),
            )
        }

    /**
     * `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: file one held group invitation,
     * at most one per sender. A newer Welcome from the same sender replaces
     * his row rather than adding a second: the question is about who he is,
     * and asking it twice gives the user nothing he could answer differently.
     */
    fun applyGroupInviteOffered(
        state: NodeUiState,
        event: NodeEvent.GroupInviteOffered,
    ): NodeUiState {
        val offer = PendingGroupInvite(
            senderHex = event.senderHex,
            groupIdHex = event.groupIdHex,
            ownerDestHex = event.ownerDestHex,
            ownerUnverified = event.ownerUnverified,
            superseded = event.superseded,
        )
        return state.copy(
            pendingGroupInvites = state.pendingGroupInvites
                .filterNot { it.senderHex == offer.senderHex } + offer,
        )
    }

    fun applySendReceiptProgress(state: NodeUiState, event: NodeEvent.SendReceipt): NodeUiState =
        if (event.status is SendStatus.Delivered || event.status is SendStatus.Failed) {
            state.copy(sendProgress = state.sendProgress - event.sendId)
        } else {
            state
        }

    /**
     * TASK-190: mark (or, on retry, unmark) the optimistic group message [msgId]
     * as not sent. Returns [state] itself when the message is not there.
     */
    fun applyGroupSendFailed(
        state: NodeUiState,
        groupIdHex: String,
        msgId: String,
        failed: Boolean,
    ): NodeUiState {
        val list = state.groupMessages[groupIdHex] ?: return state
        val i = list.indexOfFirst { it.id == msgId }
        if (i < 0) return state
        val out = list.toMutableList()
        out[i] = out[i].copy(failed = failed)
        return state.copy(groupMessages = state.groupMessages + (groupIdHex to out))
    }

    /**
     * TASK-291: the same received group message: sender, the time its row
     * is stored under and the text. A service that outlives the Activity
     * parks its events, and a new view model loads the history that already
     * holds their rows before it takes them.
     *
     * TASK-317: the sender is its key when both carry one — the core may
     * have named a row's author after the event for it was parked unnamed.
     */
    fun sameGroupMessage(a: GroupMsg, b: GroupMsg): Boolean {
        val sameSender = if (a.senderKeyHex != null && b.senderKeyHex != null) {
            a.senderKeyHex == b.senderKeyHex
        } else {
            a.senderHex == b.senderHex
        }
        return !a.mine && !b.mine && sameSender && a.timeMs == b.timeMs && a.text == b.text
    }

    /** TASK-291: the history and the live messages it does not hold, by time. */
    fun mergeGroupHistory(hist: List<GroupMsg>, live: List<GroupMsg>): List<GroupMsg> =
        live.filterNot { l -> hist.any { sameGroupMessage(it, l) } }.fold(hist, ::placeByTime)

    /**
     * TASK-509: [list] with [msg] after the last message no newer than it,
     * the order the history has (`group_history`). The end of the list is
     * then the group's latest message, which the chat list shows.
     */
    fun placeByTime(list: List<GroupMsg>, msg: GroupMsg): List<GroupMsg> {
        val at = list.indexOfLast { it.timeMs <= msg.timeMs } + 1
        return list.subList(0, at) + msg + list.subList(at, list.size)
    }

    /**
     * TASK-291: add a received group message unless the chat holds it.
     * TASK-317: a message that names its author names the earlier unnamed
     * ones of the same sender key.
     */
    fun appendGroupMessage(state: NodeUiState, groupIdHex: String, msg: GroupMsg): NodeUiState {
        val current = state.groupMessages[groupIdHex] ?: emptyList()
        val named = nameEarlier(current, msg)
        val next = if (named.any { sameGroupMessage(it, msg) }) named else placeByTime(named, msg)
        if (next === current) return state
        return state.copy(groupMessages = state.groupMessages + (groupIdHex to next))
    }

    private fun nameEarlier(list: List<GroupMsg>, msg: GroupMsg): List<GroupMsg> {
        val author = msg.senderHex ?: return list
        val key = msg.senderKeyHex ?: return list
        if (list.none { it.senderHex == null && it.senderKeyHex == key }) return list
        return list.map { if (it.senderHex == null && it.senderKeyHex == key) it.copy(senderHex = author) else it }
    }

    /**
     * The name a 1-1 peer goes by on every screen. TASK-514: the user's
     * [alias] first — the missed notification already put it first
     * (`ContactStore.trustedName`) — then the live nearby announce [heard],
     * the stored announce name [cached], the name the chat row shows
     * [shown], the address's start.
     */
    fun peerName(hash: String, alias: String?, heard: String?, cached: String?, shown: String?): String =
        alias ?: heard ?: cached ?: shown ?: hash.take(8)

    /**
     * The bubble of the received 1-1 message [ev]; [index] (the chat's size)
     * and [nowMs] keep its id unique. TASK-511: its time is the inbox row's
     * (`receivedAtMs`), not the moment the event reached the screen — events
     * wait while the Activity is stopped, and the history shows the row's.
     */
    fun receivedMessage(ev: NodeEvent.LxmfReceived, nowMs: Long, index: Int): ChatMsg =
        ChatMsg(
            id = "rx-$nowMs-$index",
            mine = false,
            text = ev.content,
            timeMs = ev.receivedAtMs,
            verified = ev.verified,
            // R3: quote from wire fields[0xFD]["min:reply"]
            // (R2 decode → FFI). Already ≤120 chars (Rust cap).
            replyQuote = ev.replyQuote,
            // TASK-433: the target, quoted from this device's copy.
            replyTo = ev.replyTo?.let { ReplyTarget(it.lxmfTimestampF64, it.mine) },
            // R4c: image from wire fields[0x06]
            // (R4b decode → FFI Attachment). name = type.
            imageBytes = ev.image?.bytes,
            imageType = ev.image?.name,
            // R4d: file from wire fields[0x05] (we take the first one;
            // the wire list is supported, UX — one file). TASK-468: a file
            // by reference is named by the event.
            fileName = ev.files.firstOrNull()?.name ?: ev.fileName,
            fileBytes = ev.files.firstOrNull()?.bytes,
            voice = ev.voice,
            fileIdHex = ev.fileIdHex,
            // MSGR-REACT (v9): sender-set wire-timestamp — UI
            // is needed as target_ts for react(). Identical to the
            // store.inbox.lxmf_timestamp_f64 (handlers write the
            // same ev.timestampUnix).
            lxmfTimestampF64 = ev.timestampUnix,
            // MSGR-ATTACH-progress receiver bar: the rhash is fetched
            // only for the Resource path (a large attachment). The UI
            // matches against `ui.receiveProgress[rhashHex]` to
            // draw the progress bar on a non-mine bubble.
            rhashHex = ev.resourceRhashHex,
            // UX-D-3: relayed path — the Bubble draws a
            // "↔↔" icon. Source = `DataPacket.hops > 0` on the
            // receive-side (opportunistic path).
            viaRelay = ev.viaRelay,
            // TASK-700 (4): the attachment the core dropped, for the bubble.
            attachmentsDropped = ev.attachmentsDropped.toInt(),
            // TASK-812: how it reached the phone, for the message details.
            arrival = ev.arrival?.toUi(),
            disappears = ev.disappears,
        )

    /**
     * The chat-list row after the received [msg]: its place is the message's
     * time, and one more unread unless the chat is [open] on screen.
     */
    fun receivedPreview(
        prev: ChatPreview?,
        msg: ChatMsg,
        peerHashHex: String,
        name: String,
        lastText: String,
        open: Boolean,
    ): ChatPreview = ChatPreview(
        peerHashHex = peerHashHex,
        name = name,
        lastText = lastText,
        lastMs = msg.timeMs,
        unread = if (open) 0 else (prev?.unread ?: 0) + 1,
    )

    /**
     * TASK-515 (1): the status a send receipt leaves on a bubble that has
     * [current]. "Delivered" is the end of the way: a later receipt of any
     * other kind (a node's late "stored", a stray "sending") does not step it
     * back. In transit the receipts move it either way, and a retry takes a
     * failed one back to "sending".
     */
    fun receiptStatus(current: MsgStatus, incoming: MsgStatus): MsgStatus =
        if (current == MsgStatus.DELIVERED) current else incoming

    /**
     * TASK-711: [msg] after the node's receipt [status]. A `Failed` receipt
     * leaves its reason on the bubble ([SendFailure]); any state but failed
     * carries none, so a retried message does not keep the last one.
     */
    fun applyReceipt(msg: ChatMsg, status: SendStatus): ChatMsg {
        val incoming = when (status) {
            is SendStatus.Delivered -> MsgStatus.DELIVERED
            is SendStatus.Failed -> MsgStatus.FAILED
            is SendStatus.WaitingForPeer -> MsgStatus.WAITING
            is SendStatus.StoredOnNode -> MsgStatus.STORED_ON_NODE
            else -> MsgStatus.SENDING
        }
        val next = receiptStatus(msg.status, incoming)
        val failure = if (next == MsgStatus.FAILED && status is SendStatus.Failed) sendFailureOf(status.reason) else null
        return msg.copy(status = next, failure = failure)
    }

    /**
     * TASK-515 (2): the chat-list row after the message [editedId] of [list]
     * changed its text: the new text when it is the last message, else [prev].
     * The rule [MessageActions.dropFromChat] follows: the line is the last
     * message's [previewText], an edit included.
     */
    internal fun previewAfterEdit(prev: ChatPreview, list: List<ChatMsg>, editedId: String, labels: PreviewLabels): ChatPreview {
        val last = list.lastOrNull { !it.system } ?: return prev
        if (last.id != editedId) return prev
        return prev.copy(lastText = last.previewText(labels))
    }

    /**
     * TASK-515 (2): the unread count of a chat that had [unread] after
     * messages left it, [before] → [after]. The unread ones are the last
     * [unread] incoming messages (a read mark clears the count to zero, and
     * every incoming one after it adds one); each of those that went takes
     * one off.
     */
    fun unreadAfterDrop(unread: Int, before: List<ChatMsg>, after: List<ChatMsg>): Int {
        if (unread <= 0) return unread
        val kept = after.mapTo(HashSet()) { it.id }
        val incoming = before.filter { !it.mine && !it.system }
        val gone = incoming.takeLast(unread).count { it.id !in kept }
        return (unread - gone).coerceAtLeast(0)
    }

    /**
     * TASK-515 (3): the preparing bubble [bubbleId] is sealed and goes out
     * now, at [nowMs]. The core writes the queue row and stamps the message
     * when it goes, so the store after a restart and the receiver place the
     * file after the texts sent while it was sealed; the bubble moves there
     * and takes that time, and the chat shows the same order.
     */
    fun sealedFileSent(list: List<ChatMsg>, bubbleId: String, fileIdHex: String, nowMs: Long): List<ChatMsg> {
        val i = list.indexOfFirst { it.id == bubbleId }
        if (i < 0) return list
        val sent = list[i].copy(sendId = bubbleId, fileIdHex = fileIdHex, preparing = false, timeMs = nowMs)
        return list.filterIndexed { j, _ -> j != i } + sent
    }

    /**
     * TASK-515 (4): a channel's stored posts [hist], read from [readStartMs],
     * merged with what the chat held meanwhile [live]. A live post the store
     * holds (same author and stamp) is dropped for its stored row; a local
     * echo of our own post made before the read is in the store under its
     * real author and stamp, so it goes too. The rest came while the store
     * was read and stays. Ordered by the stored time, as the history is.
     */
    fun mergeRosterPosts(hist: List<ChannelPost>, live: List<ChannelPost>, readStartMs: Long): List<ChannelPost> {
        val stored = hist.mapTo(HashSet()) { it.sourceHashHex to it.timestampUnix }
        val kept = live.filter { p ->
            val echo = p.id.startsWith(ECHO_POST_PREFIX)
            (p.sourceHashHex to p.timestampUnix) !in stored && !(echo && p.timeMs < readStartMs)
        }
        if (kept.isEmpty()) return hist
        return (hist + kept).sortedBy { it.timeMs }
    }

    /**
     * TASK-515 (4): the rosters of [rosterIds] whose posts the feed has not
     * read yet. The posts were read only when a channel's screen opened, so
     * after a restart the feed placed a channel by its join time with an
     * empty line.
     */
    fun rostersToHydrate(rosterIds: List<String>, posts: Map<String, List<ChannelPost>>): List<String> =
        rosterIds.filter { it !in posts }

    /** UI-3: the id prefix of the local echo of our own channel post ([RosterActions.postChannel]). */
    internal const val ECHO_POST_PREFIX = "cp-mine-"

    /**
     * TASK-291: whether a 1-1 chat already holds the received message with
     * wire timestamp [lxmfTs] — the key history and `LxmfReceived` share
     * (`inbox.lxmf_timestamp_f64`).
     */
    fun holdsReceived(list: List<ChatMsg>, lxmfTs: Double?): Boolean =
        lxmfTs != null && list.any { !it.mine && it.lxmfTimestampF64 == lxmfTs }

    /** TASK-286: record [sendId] as the latest attempt of group message [msgId]. */
    fun applyGroupSendId(state: NodeUiState, groupIdHex: String, msgId: String, sendId: String): NodeUiState {
        val list = state.groupMessages[groupIdHex] ?: return state
        val i = list.indexOfFirst { it.id == msgId }
        if (i < 0) return state
        val out = list.toMutableList()
        out[i] = out[i].copy(sendId = sendId)
        return state.copy(groupMessages = state.groupMessages + (groupIdHex to out))
    }

    /**
     * TASK-286: a `Failed` receipt for one of our group sends marks its bubble.
     * The handler used to look in the 1-1 chats only, so the bubble kept
     * "sent" after the core gave up.
     */
    fun applyGroupSendReceipt(state: NodeUiState, event: NodeEvent.SendReceipt): NodeUiState {
        if (event.status !is SendStatus.Failed) return state
        for ((gid, list) in state.groupMessages) {
            val msg = list.firstOrNull { it.mine && it.sendId == event.sendId } ?: continue
            return applyGroupSendFailed(state, gid, msg.id, failed = true)
        }
        return state
    }

    /**
     * MSGR-READ: mark our (mine) messages as read with `readAtMs = nowMs`.
     * TASK-513: by the cursor [readTo], as the store does
     * (`outbox_mark_read_to`: `lxmf_timestamp_f64 <= read_to`), not by
     * [count] in list order: a bubble with no wire stamp yet stays unread,
     * and the list's order is not the stamps' order. Returns a NEW list OR
     * the original instance if nothing was marked (the caller decides
     * whether to publish() that way). `count == 0` ⇒ the store marked
     * nothing ⇒ no-op (idempotent re-mark).
     */
    fun applyReadReceipt(list: List<ChatMsg>, count: Int, readTo: Double, nowMs: Long): List<ChatMsg> {
        if (count <= 0) return list
        var marked = 0
        val out = list.toMutableList()
        for (i in out.indices) {
            val m = out[i]
            val ts = m.lxmfTimestampF64 ?: continue
            if (m.mine && m.readAtMs == null && ts <= readTo) {
                out[i] = m.copy(readAtMs = nowMs)
                marked++
            }
        }
        return if (marked > 0) out else list
    }

    /**
     * TASK-426: the peer started our voice notes stamped [heard]; mark those
     * rows heard at [nowMs]. Only our voice notes not marked yet, each by its
     * own stamp (epsilon 1e-9, as [indexOfTimestamp]): the receipt names
     * voices, it is no cursor. The original instance if nothing was marked.
     */
    fun applyHeardReceipt(list: List<ChatMsg>, heard: List<Double>, nowMs: Long): List<ChatMsg> {
        var out: MutableList<ChatMsg>? = null
        for (i in list.indices) {
            val m = list[i]
            val ts = m.lxmfTimestampF64 ?: continue
            if (!m.mine || !m.voice || m.heardAtMs != null) continue
            if (heard.none { kotlin.math.abs(it - ts) < 1e-9 }) continue
            val dst = out ?: list.toMutableList().also { out = it }
            dst[i] = m.copy(heardAtMs = nowMs)
        }
        return out ?: list
    }

    /**
     * TASK-446: the user started the peer's voice note stamped [voiceTsF64];
     * mark it heard here at [nowMs], so its "not heard" dot goes on the
     * start. The store gets the same mark (`mark_voice_heard`) and the
     * history carries it after a restart. Only an incoming voice not marked
     * yet (epsilon 1e-9, as [indexOfTimestamp]); the original instance if
     * nothing was marked.
     */
    fun markVoiceHeardHere(list: List<ChatMsg>, voiceTsF64: Double, nowMs: Long): List<ChatMsg> {
        val i = list.indexOfFirst { m ->
            !m.mine && m.voice && m.heardAtMs == null &&
                m.lxmfTimestampF64?.let { kotlin.math.abs(it - voiceTsF64) < 1e-9 } == true
        }
        if (i < 0) return list
        return list.toMutableList().also { it[i] = it[i].copy(heardAtMs = nowMs) }
    }

    /**
     * MSGR-EDITDEL: apply an edit to the message with `lxmfTimestampF64 == targetTsF64`
     * (epsilon 1e-9, as in REACT). Target not found — the original list.
     */
    fun applyEdit(
        list: List<ChatMsg>,
        targetTsF64: Double,
        newContent: String,
        editAtMs: Long,
    ): List<ChatMsg> {
        val i = indexOfTimestamp(list, targetTsF64)
        if (i < 0) return list
        val out = list.toMutableList()
        out[i] = out[i].copy(editContent = newContent, editAtMs = editAtMs)
        return out
    }

    /**
     * TASK-417: the peer erased the message `targetTsF64` of side [mine]
     * (`DeleteApplied`): its bubble goes, with no placeholder. The target not
     * found — the original list.
     */
    fun applyDelete(list: List<ChatMsg>, targetTsF64: Double, mine: Boolean): List<ChatMsg> =
        withoutMessage(list, indexOfReplyTarget(list, ReplyTarget(targetTsF64, mine)))

    /**
     * TASK-417: [list] without the row at [index], erased as the core erases
     * it: the replies to it lose their copy of it, by reference (TASK-433) or,
     * in the old format, by the snippet its text starts with
     * (`Store::quotes_of`). `index < 0` — the original list.
     */
    fun withoutMessage(list: List<ChatMsg>, index: Int): List<ChatMsg> {
        val gone = list.getOrNull(index) ?: return list
        val target = gone.asReplyTarget()
        val texts = listOfNotNull(gone.text, gone.editContent)
        return list.filterIndexed { j, _ -> j != index }.map { m ->
            val quote = m.replyQuote
            val quotesIt = when (val to = m.replyTo) {
                null -> !quote.isNullOrEmpty() && texts.any { it.startsWith(quote) }
                else -> target != null && to.mine == target.mine &&
                    kotlin.math.abs(to.lxmfTimestampF64 - target.lxmfTimestampF64) < 1e-9
            }
            if (quotesIt && quote != null) m.copy(replyQuote = null) else m
        }
    }

    /**
     * MSGR-REACT fresh-outbox-ts: our row [sendId] learned its wire stamp
     * (`OutboxLxmfTimestampSet`). Not found — the original list.
     */
    fun applyOutboxTimestamp(list: List<ChatMsg>, sendId: String, tsF64: Double): List<ChatMsg> {
        val i = list.indexOfFirst { it.sendId == sendId }
        if (i < 0) return list
        val out = list.toMutableList()
        out[i] = out[i].copy(lxmfTimestampF64 = tsF64)
        return out
    }

    /**
     * MSGR-REACT: apply a reaction to the message `targetTsF64`. `side` sets the
     * slot (MINE = our device, THEIRS = the peer). An empty `emoji` ⇒ clear the slot.
     * If the target is not found — the original list.
     */
    fun applyReaction(
        list: List<ChatMsg>,
        targetTsF64: Double,
        side: ReactionSide,
        emoji: String,
    ): List<ChatMsg> {
        val i = indexOfTimestamp(list, targetTsF64)
        if (i < 0) return list
        val resolved = emoji.ifEmpty { null }
        val out = list.toMutableList()
        out[i] = when (side) {
            ReactionSide.MINE -> out[i].copy(reactionMineEmoji = resolved)
            ReactionSide.THEIRS -> out[i].copy(reactionTheirsEmoji = resolved)
        }
        return out
    }

    /**
     * Index of the message with `lxmfTimestampF64 == target` (epsilon 1e-9) or -1.
     * Rows with a `null` ts (legacy/pre-v8) are skipped.
     */
    private fun indexOfTimestamp(list: List<ChatMsg>, target: Double): Int =
        list.indexOfFirst { m ->
            m.lxmfTimestampF64 != null &&
                kotlin.math.abs(m.lxmfTimestampF64 - target) < 1e-9
        }
}
