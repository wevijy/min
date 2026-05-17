package org.min.android.ui.chat

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.minColors

/**
 * Пузырь сообщения (Min.html Bubble, Variant A): асимметричные углы, статус.
 * MSGR-EPHEMERAL E3: при `ephemeral` (per-chat TTL включён, E1b-UI) —
 * субтильная честная метка-часы (НЕ live-countdown: тикающий таймер
 * подразумевал бы enforced-точность, которой фича лишена — получатель
 * может не удалить; honest-scope мандат). Метка = «в этом чате
 * сообщения исчезают», не per-message гарантия.
 */
@Composable
fun Bubble(msg: ChatMsg, ephemeral: Boolean = false, onRetry: (() -> Unit)? = null) {
    val mine = msg.mine
    val canRetry = mine && msg.status == MsgStatus.FAILED
    // Зависит только от `mine` — мемоизируем (Bubble recompose'ится на каждое
    // изменение status/time в списке; без remember — лишняя аллокация на пузырь).
    val shape = remember(mine) {
        RoundedCornerShape(
            topStart = 16.dp,
            topEnd = 16.dp,
            bottomEnd = if (mine) 6.dp else 16.dp,
            bottomStart = if (mine) 16.dp else 6.dp,
        )
    }
    val bg = if (mine) MaterialTheme.minColors.bubbleMe else MaterialTheme.minColors.bubbleThem
    val time = remember(msg.timeMs) { hhmm(msg.timeMs) }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 1.dp),
        horizontalArrangement = if (mine) Arrangement.End else Arrangement.Start,
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth(0.78f)
                .background(bg, shape)
                .clickable(enabled = canRetry) { onRetry?.invoke() }
                .padding(start = 10.dp, end = 10.dp, top = 6.dp, bottom = 4.dp),
        ) {
            Text(
                text = msg.text,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.padding(end = if (mine) 44.dp else 30.dp, bottom = 10.dp),
            )
            Row(
                modifier = Modifier.align(Alignment.BottomEnd),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (!mine && !msg.verified) {
                    Text(
                        "⚠",
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.labelSmall,
                    )
                }
                if (ephemeral) {
                    Icon(
                        MinIcons.Clock,
                        contentDescription = stringResource(R.string.chat_ephemeral_badge),
                        tint = MaterialTheme.minColors.text2,
                        modifier = Modifier.size(11.dp),
                    )
                }
                Text(
                    time,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelSmall,
                )
                if (mine) {
                    val c = when (msg.status) {
                        MsgStatus.DELIVERED -> MaterialTheme.minColors.ok
                        MsgStatus.FAILED -> MaterialTheme.colorScheme.error
                        MsgStatus.SENDING -> MaterialTheme.minColors.text2
                    }
                    Icon(
                        MinIcons.Check2,
                        contentDescription = msg.status.name,
                        tint = c,
                        modifier = Modifier.size(13.dp),
                    )
                }
            }
        }
    }
}

private fun hhmm(ms: Long): String {
    val d = java.util.Date(ms)
    return java.text.SimpleDateFormat("HH:mm", java.util.Locale.getDefault()).format(d)
}
