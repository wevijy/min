package org.min.android.ui.groups

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.GroupMsg
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * GROUP-FS F11-S5: минимальный экран чата MLS-группы. LazyColumn сообщений +
 * композер. Persist-cross-restart НЕ реализован (live-only; см. carry
 * [F5-group-history-ffi] — group_history FFI = S5+). Member list / admin
 * actions — F11-S6 (overflow в header).
 *
 * Source-of-truth: `state.groupMessages[gid]` (mirror channelPosts).
 */
@Composable
fun GroupChatScreen(
    nodeVm: NodeViewModel,
    groupIdHex: String,
    groupName: String,
    onBack: () -> Unit,
) {
    val state by nodeVm.state.collectAsState()
    val gid = remember(groupIdHex) { groupIdHex.lowercase() }
    val messages = state.groupMessages[gid] ?: emptyList()
    var draft by remember { mutableStateOf("") }
    val listState = rememberLazyListState()

    // Авто-скролл вниз при новом сообщении.
    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) {
            listState.animateScrollToItem(messages.size - 1)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .imePadding()
            .navigationBarsPadding(),
    ) {
        ScreenHeader(title = groupName, onBack = onBack)
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            if (messages.isEmpty()) {
                Text(
                    text = stringResource(R.string.group_chat_empty),
                    color = MaterialTheme.colorScheme.onBackground,
                    modifier = Modifier.padding(16.dp).align(Alignment.Center),
                )
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier.fillMaxSize().padding(horizontal = 8.dp),
                ) {
                    items(messages, key = { it.id }) { msg ->
                        GroupBubble(msg = msg, nameFor = nodeVm::contactName)
                    }
                }
            }
        }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surface)
                .padding(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedTextField(
                value = draft,
                onValueChange = { draft = it.take(4096) },
                modifier = Modifier.weight(1f),
                placeholder = { Text(stringResource(R.string.group_chat_placeholder)) },
                singleLine = false,
            )
            IconButton(
                onClick = {
                    val text = draft.trim()
                    if (text.isNotEmpty()) {
                        nodeVm.sendGroupMessage(gid, text)
                        draft = ""
                    }
                },
            ) {
                Icon(
                    MinIcons.Send,
                    contentDescription = stringResource(R.string.group_chat_send),
                    tint = MaterialTheme.colorScheme.primary,
                )
            }
        }
    }
}

@Composable
private fun GroupBubble(msg: GroupMsg, nameFor: (String) -> String?) {
    val time = remember(msg.timeMs) {
        SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(msg.timeMs))
    }
    val displayName = if (msg.mine) null else (nameFor(msg.senderHex) ?: msg.senderHex.take(8))
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        horizontalArrangement = if (msg.mine) Arrangement.End else Arrangement.Start,
    ) {
        Column(
            modifier = Modifier
                .clip(RoundedCornerShape(12.dp))
                .background(
                    if (msg.mine) MaterialTheme.colorScheme.primaryContainer
                    else MaterialTheme.colorScheme.surfaceVariant,
                )
                .padding(horizontal = 10.dp, vertical = 6.dp),
        ) {
            if (displayName != null) {
                Text(
                    displayName,
                    color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.labelSmall,
                )
            }
            Text(
                msg.text,
                color = if (msg.mine) MaterialTheme.colorScheme.onPrimaryContainer
                        else MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                time,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.labelSmall,
                modifier = Modifier.align(Alignment.End),
            )
        }
    }
}
