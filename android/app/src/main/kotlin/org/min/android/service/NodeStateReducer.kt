// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.min.android.R
import org.min.android.ui.chat.ChatMsg
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.ReactionSide
import uniffi.min_ffi.SendStatus

/**
 * DEBT-3: чистое ядро state-перехода [NodeViewModel].
 *
 * `reduce(state, event, nowMs) -> NodeUiState` (RORO) — детерминированная,
 * без Android-зависимостей, тестируется без конструирования ViewModel.
 *
 * Граница (намеренно частичная — поведение сохраняется 1:1):
 *  - ЗДЕСЬ живут только события, чей эффект — это переход полей самого
 *    [NodeUiState] (peers/secureSessions/sendProgress/receiveProgress/
 *    channelPosts/groupBlocked/…). Для не-обработанных событий [reduce]
 *    возвращает `state` без изменений — их инлайн-ветки остаются в
 *    [NodeViewModel.reduce] (FFI/store/нотификации/корутины).
 *  - Сообщения чата хранятся в `NodeViewModel` как mutable `msgMap`
 *    (`Map<peer, MutableList<ChatMsg>>`), вне [NodeUiState]. Поэтому
 *    list-mutating события (LxmfReceived/SendReceipt-list-patch/Reaction/
 *    Read/Edit/Delete/Typing/Screenshot/Announce) НЕ проходят через
 *    [reduce]. Их чистая логика поиска-и-копирования вынесена сюда
 *    отдельными pure-функциями ([applyReadReceipt]/[applyEdit]/
 *    [applyDelete]/[applyReaction]) — ViewModel вызывает их, поведение
 *    идентично, а тесты бьют по ним напрямую.
 *
 * `nowMs` инъектируется (а не `System.currentTimeMillis()` внутри),
 * чтобы переход оставался чистой функцией и был детерминированно тестируем.
 */
object NodeStateReducer {

    /**
     * Чистый переход для событий, влияющих только на поля [NodeUiState].
     * Не-обработанные варианты возвращают `state` неизменным (обрабатываются
     * инлайн в [NodeViewModel.reduce] из-за побочных эффектов / mutable-списков).
     */
    fun reduce(state: NodeUiState, event: NodeEvent, nowMs: Long): NodeUiState =
        when (event) {
            is NodeEvent.PeerConnected ->
                state.copy(running = true, peers = state.peers + event.addr)

            is NodeEvent.PeerDisconnected ->
                state.copy(peers = state.peers - event.addr)

            is NodeEvent.ResourceSendProgress ->
                state.copy(sendProgress = state.sendProgress + (event.sendId to event.progress))

            is NodeEvent.ResourceReceiveProgress -> {
                // MSGR-ATTACH-progress-rx: progress >= 1.0 → следующий
                // LxmfReceived принесёт payload, placeholder уже не нужен.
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

            is NodeEvent.SecureSessionFailed ->
                state.copy(
                    securePending = state.securePending - event.destHex,
                    // TASK-190: plain words; the core's reason is logged by the VM.
                    error = R.string.err_secure_session,
                )

            is NodeEvent.ChannelPostReceived -> {
                // UI-3: append к posts для этого roster'а (live-only).
                val cur = state.channelPosts[event.rosterIdHex] ?: emptyList()
                val post = ChannelPost(
                    id = "cp-${event.timestampUnix}-${event.sourceHashHex.take(8)}-${cur.size}",
                    rosterIdHex = event.rosterIdHex,
                    sourceHashHex = event.sourceHashHex,
                    timestampUnix = event.timestampUnix,
                    content = event.content,
                    timeMs = nowMs,
                    relayedFromHex = event.relayedFromHex,
                )
                state.copy(
                    channelPosts = state.channelPosts + (event.rosterIdHex to (cur + post)),
                )
            }

            is NodeEvent.GroupMemberBlocked -> {
                // F10 S2: incremental add в blocked-set (idempotent, Set-семантика).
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
     * MSGR-ATTACH-progress: на финальный Delivered/Failed убираем запись
     * прогресса отправки. Чистый срез [NodeEvent.SendReceipt] (патч самого
     * msgMap-списка остаётся в ViewModel). Для не-финальных статусов — no-op.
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
            is SendStatus.Failed -> status.reason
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
     * MSGR-READ: пометить наши (mine) сообщения прочитанными. Идём по тому же
     * chronologically-ascending порядку, что и store, и помечаем первые
     * `count` ещё-непрочитанных mine-строк `readAtMs = nowMs`. Возвращает
     * новый список ИЛИ исходный инстанс, если ничего не помечено (caller так
     * решает, надо ли publish()). `count == 0` ⇒ no-op (idempotent re-mark).
     */
    fun applyReadReceipt(list: List<ChatMsg>, count: Int, nowMs: Long): List<ChatMsg> {
        if (count <= 0) return list
        var marked = 0
        val out = list.toMutableList()
        for (i in out.indices) {
            val m = out[i]
            if (m.mine && m.readAtMs == null) {
                out[i] = m.copy(readAtMs = nowMs)
                marked++
                if (marked >= count) break
            }
        }
        return if (marked > 0) out else list
    }

    /**
     * MSGR-EDITDEL: применить edit к сообщению с `lxmfTimestampF64 == targetTsF64`
     * (cmp с эпсилоном 1e-9, как REACT). Если target не найден — исходный список.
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
     * MSGR-EDITDEL: пометить сообщение `targetTsF64` удалённым (`deletedAtMs`).
     * Если target не найден — исходный список.
     */
    fun applyDelete(list: List<ChatMsg>, targetTsF64: Double, deletedAtMs: Long): List<ChatMsg> {
        val i = indexOfTimestamp(list, targetTsF64)
        if (i < 0) return list
        val out = list.toMutableList()
        out[i] = out[i].copy(deletedAtMs = deletedAtMs)
        return out
    }

    /**
     * MSGR-REACT: применить реакцию к сообщению `targetTsF64`. `side` задаёт
     * слот (MINE=наше устройство, THEIRS=peer). Пустой `emoji` ⇒ снять слот.
     * Если target не найден — исходный список.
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
     * Индекс сообщения с `lxmfTimestampF64 == target` (эпсилон 1e-9) или -1.
     * `null`-ts строки (legacy/pre-v8) пропускаются.
     */
    private fun indexOfTimestamp(list: List<ChatMsg>, target: Double): Int =
        list.indexOfFirst { m ->
            m.lxmfTimestampF64 != null &&
                kotlin.math.abs(m.lxmfTimestampF64 - target) < 1e-9
        }
}
