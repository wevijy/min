// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinSheet
import org.min.android.ui.components.dateAndTime
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors

/** TASK-691: one's own message on its way, not yet delivered nor failed. */
internal fun ChatMsg.inTransit(): Boolean = mine && !system && shownStatus() in IN_TRANSIT

/**
 * TASK-691 (decision 2026-12-12): the one message whose bubble says
 * in words how long it waits — the last of one's own still on its way. On
 * every other bubble the words would be noise.
 */
internal fun lastWaitingId(messages: List<ChatMsg>): String? = messages.lastOrNull { it.inTransit() }?.id

/**
 * TASK-711: the one message whose bubble says why it was not delivered —
 * the last of one's own that failed, as [lastWaitingId] is for the waiting.
 */
internal fun lastFailedId(messages: List<ChatMsg>): String? =
    messages.lastOrNull { it.mine && !it.system && it.shownStatus() == MsgStatus.FAILED }?.id

/** The full words of a delivery state; [read] only counts for a delivered message. */
@StringRes
internal fun statusWords(status: MsgStatus, read: Boolean): Int = when {
    status == MsgStatus.FAILED -> R.string.msg_status_failed
    status == MsgStatus.WAITING -> R.string.msg_status_waiting
    status == MsgStatus.AWAITING_TRANSPORT -> R.string.msg_status_awaiting_transport
    status == MsgStatus.STORED_ON_NODE -> R.string.msg_status_stored_on_node
    status == MsgStatus.SENDING -> R.string.msg_status_pending
    read -> R.string.msg_status_read
    else -> R.string.msg_status_delivered
}

/** The short words a waiting bubble says before its age ("Ждёт адресата · 2 ч"). */
@StringRes
internal fun waitWords(status: MsgStatus): Int = when (status) {
    MsgStatus.STORED_ON_NODE -> R.string.msg_status_on_node_short
    else -> statusWords(status, read = false)
}

/** What happens next to a message in [status], in the person's words. */
@StringRes
internal fun nextWords(status: MsgStatus, read: Boolean): Int = when {
    status == MsgStatus.FAILED -> R.string.msg_details_next_failed
    status == MsgStatus.WAITING -> R.string.msg_details_next_waiting
    status == MsgStatus.AWAITING_TRANSPORT -> R.string.msg_details_next_transport
    status == MsgStatus.STORED_ON_NODE -> R.string.msg_details_next_node
    status == MsgStatus.SENDING -> R.string.msg_details_next_sending
    read -> R.string.msg_details_next_read
    else -> R.string.msg_details_next_delivered
}

/**
 * TASK-691 §5 (decisions 2026-12-12 and 2026-12-13): «Подробнее о
 * сообщении». The bubble keeps three marks — on its way, delivered, not
 * delivered — and the seven states live here, with what the phone knows
 * honestly: when it was sent, to whom, where it is now and what comes next.
 * The phone keeps no history of the steps (`ChatMsg.readAtMs` is the only
 * moment it stores), so none is promised. It is also the TalkBack way to
 * every state the bubble draws as one glyph.
 *
 * TASK-812 (decided 2026-12-16): an incoming message has details too — from
 * whom, when it came, and how: the interface and the relays it went
 * through ([ChatMsg.arrival]), shown to everyone. [peerName] is the sender
 * there.
 */
@Composable
internal fun MessageDetailsSheet(
    msg: ChatMsg,
    peerName: String,
    showRead: Boolean,
    onDismiss: () -> Unit,
) {
    MinSheet(onDismiss = onDismiss) {
        MessageDetails(msg, peerName, showRead, nowMs = rememberMinuteClock())
    }
}

@Composable
internal fun MessageDetails(msg: ChatMsg, peerName: String, showRead: Boolean, nowMs: Long) {
    if (!msg.mine) {
        IncomingDetails(msg, peerName, nowMs)
        return
    }
    val ctx = LocalContext.current
    val status = msg.shownStatus()
    val read = showRead && msg.readAtMs != null
    val words = stringResource(statusWords(status, read))
    val state = if (msg.inTransit()) {
        stringResource(R.string.msg_wait_line, words, ageText(ageOf(nowMs - msg.timeMs)))
    } else {
        words
    }
    Column(
        modifier = Modifier.padding(horizontal = MinSpacing.s8),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Text(
            stringResource(R.string.msg_details_title),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.semantics { heading() },
        )
        val shown = msg.editContent ?: msg.text
        if (shown.isNotBlank()) {
            Text(
                shown,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Row(
            modifier = Modifier.chatTag(ChatElement.DETAILS_STATE),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
        ) {
            val failed = status == MsgStatus.FAILED
            Icon(
                if (failed) MinIcons.Warning else if (msg.inTransit()) MinIcons.Clock else MinIcons.Check1,
                contentDescription = null,
                tint = if (failed) MaterialTheme.colorScheme.error else MaterialTheme.minColors.text2,
                modifier = Modifier.size(18.dp),
            )
            Text(
                state,
                color = if (failed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
            )
        }
        // TASK-711: why the node gave up on it, in words.
        msg.failure?.takeIf { status == MsgStatus.FAILED }?.let { failure ->
            DetailLine(
                stringResource(R.string.msg_details_reason),
                stringResource(failure.words),
                Modifier.chatTag(ChatElement.DETAILS_REASON),
            )
        }
        DetailLine(
            stringResource(R.string.msg_details_sent),
            dateAndTime(ctx, msg.timeMs, nowMs),
            Modifier.chatTag(ChatElement.DETAILS_SENT_AT),
        )
        DetailLine(stringResource(R.string.msg_details_to), peerName)
        if (read) {
            msg.readAtMs?.let { at -> DetailLine(stringResource(R.string.msg_status_read), dateAndTime(ctx, at, nowMs)) }
        }
        Text(
            stringResource(nextWords(status, read), peerName),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.chatTag(ChatElement.DETAILS_NEXT),
        )
        Text(
            stringResource(R.string.msg_details_no_history),
            color = MaterialTheme.minColors.text3,
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

/** TASK-812: an incoming message — from whom, when, and how it came when the core knows. */
@Composable
private fun IncomingDetails(msg: ChatMsg, peerName: String, nowMs: Long) {
    val ctx = LocalContext.current
    Column(
        modifier = Modifier.padding(horizontal = MinSpacing.s8),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Text(
            stringResource(R.string.msg_details_title),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.semantics { heading() },
        )
        val shown = msg.editContent ?: msg.text
        if (shown.isNotBlank()) {
            Text(
                shown,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
        DetailLine(stringResource(R.string.msg_details_from), peerName)
        DetailLine(stringResource(R.string.msg_details_received), dateAndTime(ctx, msg.timeMs, nowMs))
        msg.arrival?.let { arrival ->
            DetailLine(
                stringResource(R.string.msg_details_came),
                arrivalText(arrival),
                Modifier.chatTag(ChatElement.DETAILS_ARRIVAL),
            )
        }
    }
}

/** One "label — value" line of the details; wraps, never clips, at font 1.3. */
@Composable
private fun DetailLine(label: String, value: String, modifier: Modifier = Modifier) {
    Row(modifier = modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
        Text(
            label,
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(DETAIL_LABEL_WEIGHT),
        )
        Text(
            value,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.weight(1f),
        )
    }
}

/** The label column of a detail line takes this share of the value's width. */
private const val DETAIL_LABEL_WEIGHT = 0.6f

// Fixed timestamp: 2026-09-29 12:34 UTC, so screenshots do not drift with the clock.
private const val PREVIEW_TIME_MS = 1_790_685_240_000L
private const val PREVIEW_WAIT_MS = 2 * 60 * 60 * 1000L

/** TASK-812: an incoming message relayed once over Wi-Fi. */
@MinPreviews
@Composable
private fun MessageDetailsIncomingPreview() {
    MinPreviewSurface {
        MessageDetails(
            ChatMsg(
                "2",
                mine = false,
                text = "Я на месте",
                timeMs = PREVIEW_TIME_MS,
                arrival = MsgArrival(ArrivalVia.WIFI, hops = 1),
            ),
            peerName = "Анна",
            showRead = true,
            nowMs = PREVIEW_TIME_MS + PREVIEW_WAIT_MS,
        )
    }
}

/** TASK-812: an incoming message a mail node handed over. */
@MinPreviews
@Composable
private fun MessageDetailsMailNodePreview() {
    MinPreviewSurface {
        MessageDetails(
            ChatMsg(
                "3",
                mine = false,
                text = "Пока тебя не было",
                timeMs = PREVIEW_TIME_MS,
                arrival = MsgArrival(ArrivalVia.INTERNET, hops = 0, mailNode = true),
            ),
            peerName = "Анна",
            showRead = true,
            nowMs = PREVIEW_TIME_MS + PREVIEW_WAIT_MS,
        )
    }
}

/** 5.2 without the sheet's window: a message waiting for its addressee for two hours. */
@MinPreviews
@Composable
private fun MessageDetailsWaitingPreview() {
    MinPreviewSurface {
        MessageDetails(
            ChatMsg("1", mine = true, text = "Буду через 10", timeMs = PREVIEW_TIME_MS, status = MsgStatus.WAITING),
            peerName = "Анна",
            showRead = true,
            nowMs = PREVIEW_TIME_MS + PREVIEW_WAIT_MS,
        )
    }
}
