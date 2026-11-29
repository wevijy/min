// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.channels

import org.min.android.ui.takeWithoutSplitting
import org.min.android.ui.theme.MinSpacing
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.selection.toggleable
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.channel.ChannelPostView
import org.min.android.R
import org.min.android.ui.draft.DraftState
import org.min.android.ui.draft.rememberDraft
import uniffi.min_ffi.DraftChatKind
import org.min.android.service.NodeViewModel
import org.min.android.service.messageFor
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader

/** Test tags of the channel screen and the create dialog (ui-test). */
object ChannelTags {
    const val COMPOSER = "channel_composer"
    const val PUBLISH = "channel_publish"
    const val CREATE_NAME = "channel_create_name"
    const val CREATE_DESCRIPTION = "channel_create_description"
    const val CREATE_PRIVATE = "channel_create_private"
    const val CREATE_CONFIRM = "channel_create_confirm"
    const val INVITE = "channel_invite"
    const val INVITE_CANDIDATE = "channel_invite_candidate"
}

/**
 * One `min.channel` channel — its feed, pulled from the host, and
 * for a channel hosted here a composer.
 */
@Composable
fun ChannelScreen(nodeVm: NodeViewModel, channelHex: String, onBack: () -> Unit) {
    val ui by nodeVm.state.collectAsState()
    val hosted = ui.hostedChannels.firstOrNull { it.channelHex == channelHex }
    val found = ui.foundChannels.firstOrNull { it.channelHex == channelHex }
    val title = hosted?.name ?: found?.name?.ifBlank { null } ?: channelHex.take(8)

    var inviting by remember { mutableStateOf(false) }

    LaunchedEffect(channelHex) {
        nodeVm.channels.refreshHostedChannels()
        nodeVm.channels.pullChannel(channelHex)
    }

    ChannelContent(
        title = title,
        posts = ui.channelFeeds[channelHex].orEmpty(),
        canPublish = hosted != null,
        error = ui.channelError.messageFor(channelHex),
        loading = channelHex in ui.channelsPulling,
        onPublish = { nodeVm.channels.publishToChannel(channelHex, it) },
        channelHex = channelHex,
        onPull = { nodeVm.channels.pullChannel(channelHex) },
        onBack = onBack,
        onInvite = if (hosted?.isPrivate == true) {
            { inviting = true }
        } else {
            null
        },
    )

    if (inviting) {
        InviteToChannelDialog(
            candidates = ui.chats
                .filterNot { it.peerHashHex.equals(ui.savedChatHash, ignoreCase = true) }
                .distinctBy { it.peerHashHex }
                .map { it.peerHashHex to it.name.ifBlank { it.peerHashHex.take(8) } },
            onInvite = { peerHashHex ->
                inviting = false
                nodeVm.channels.inviteToChannel(channelHex, peerHashHex)
            },
            onDismiss = { inviting = false },
        )
    }
}

/**
 * TASK-246: pick a chat to invite to a private channel. The invite goes to
 * that person as a message in the chat.
 */
@Composable
private fun InviteToChannelDialog(
    candidates: List<Pair<String, String>>,
    onInvite: (peerHashHex: String) -> Unit,
    onDismiss: () -> Unit,
) {
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.channel_invite_title)) },
        text = {
            if (candidates.isEmpty()) {
                Text(stringResource(R.string.channel_invite_empty))
            } else {
                LazyColumn(modifier = Modifier.fillMaxWidth().heightIn(max = 280.dp)) {
                    items(candidates, key = { it.first }) { (hash, name) ->
                        Text(
                            text = name,
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onInvite(hash) }
                                .padding(vertical = MinSpacing.s12)
                                .testTag(ChannelTags.INVITE_CANDIDATE),
                        )
                    }
                }
            }
        },
        confirmButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.channels_close)) }
        },
    )
}

/** The channel screen without the view model: what the ui-test drives. */
@Composable
fun ChannelContent(
    title: String,
    posts: List<ChannelPostView>,
    canPublish: Boolean,
    @StringRes error: Int?,
    loading: Boolean = false,
    onPublish: suspend (String) -> Boolean,
    onPull: () -> Unit,
    onBack: () -> Unit,
    onInvite: (() -> Unit)? = null,
    channelHex: String? = null,
) {
    // TASK-553: a channel's draft is kept in the store; without an address
    // (the ui-tests) it lives only as long as the screen.
    val channelDraft = if (channelHex != null) {
        rememberDraft<Nothing>(DraftChatKind.CHANNEL, channelHex, null)
    } else {
        remember { DraftState<Nothing>() }
    }
    var draft by channelDraft::text
    // TASK-553: the text leaves the field only once the post went out; a
    // refusal keeps it, so the user does not type it again.
    var publishing by remember { mutableStateOf(false) }
    val publishScope = rememberCoroutineScope()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(
            title = title,
            onBack = onBack,
            right = {
                Row {
                    onInvite?.let {
                        TextButton(onClick = it, modifier = Modifier.testTag(ChannelTags.INVITE)) {
                            Text(stringResource(R.string.channel_invite))
                        }
                    }
                    TextButton(onClick = onPull, enabled = !loading) {
                        Text(stringResource(R.string.channel_pull))
                    }
                }
            },
        )
        error?.let {
            Text(
                text = stringResource(it),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = MinSpacing.s16),
            )
        }
        LazyColumn(modifier = Modifier.weight(1f).fillMaxWidth()) {
            if (posts.isEmpty() && loading) {
                item {
                    Row(
                        modifier = Modifier.padding(MinSpacing.s16),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        Text(
                            text = stringResource(R.string.channel_loading_posts),
                            color = MaterialTheme.colorScheme.onBackground,
                        )
                    }
                }
            } else if (posts.isEmpty()) {
                item {
                    Text(
                        text = stringResource(R.string.channel_no_posts),
                        color = MaterialTheme.colorScheme.onBackground,
                        modifier = Modifier.padding(MinSpacing.s16),
                    )
                }
            }
            items(posts, key = { it.publisherHex + "/" + it.seq }) { post ->
                Text(
                    text = post.body,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
                )
            }
        }
        if (canPublish) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(MinSpacing.s8),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
            ) {
                OutlinedTextField(
                    value = draft,
                    onValueChange = { draft = it },
                    label = { Text(stringResource(R.string.channel_composer)) },
                    maxLines = 4,
                    modifier = Modifier.weight(1f).testTag(ChannelTags.COMPOSER),
                )
                IconButton(
                    onClick = {
                        val text = draft.trim()
                        publishing = true
                        publishScope.launch {
                            if (onPublish(text) && draft.trim() == text) draft = ""
                            publishing = false
                        }
                    },
                    enabled = draft.isNotBlank() && !publishing,
                    modifier = Modifier.testTag(ChannelTags.PUBLISH),
                ) {
                    Icon(
                        MinIcons.Send,
                        contentDescription = stringResource(R.string.channel_publish),
                        tint = MaterialTheme.colorScheme.primary,
                    )
                }
            }
        }
    }
}

/**
 * Name, description and kind of a new channel. The card stamp is
 * worked out after the confirm, off the screen.
 */
@Composable
fun CreateChannelDialog(
    onDismiss: () -> Unit,
    onCreate: (name: String, description: String, isPrivate: Boolean) -> Unit,
) {
    var name by remember { mutableStateOf("") }
    var description by remember { mutableStateOf("") }
    var isPrivate by remember { mutableStateOf(false) }
    var tried by remember { mutableStateOf(false) }
    val nameMissing = tried && name.isBlank()
    MinDialog(
        onDismissRequest = onDismiss,
        // TASK-558: a stray tap does not throw away what was typed.
        discardGuard = name.isNotEmpty() || description.isNotEmpty(),
        title = { Text(stringResource(R.string.channel_create_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
                OutlinedTextField(
                    value = name,
                    // TASK-558: the cut keeps an emoji whole, as the group's does.
                    onValueChange = { name = it.takeWithoutSplitting(64) },
                    label = { Text(stringResource(R.string.channel_name)) },
                    singleLine = true,
                    isError = nameMissing,
                    supportingText = if (nameMissing) {
                        { Text(stringResource(R.string.form_name_required)) }
                    } else {
                        null
                    },
                    modifier = Modifier.testTag(ChannelTags.CREATE_NAME),
                )
                OutlinedTextField(
                    value = description,
                    onValueChange = { description = it.takeWithoutSplitting(256) },
                    label = { Text(stringResource(R.string.channel_description)) },
                    maxLines = 4,
                    modifier = Modifier.testTag(ChannelTags.CREATE_DESCRIPTION),
                )
                // TASK-190: the whole row is the checkbox, label included.
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .toggleable(
                            value = isPrivate,
                            role = Role.Checkbox,
                            onValueChange = { isPrivate = it },
                        )
                        .testTag(ChannelTags.CREATE_PRIVATE),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Checkbox(checked = isPrivate, onCheckedChange = null)
                    Text(stringResource(R.string.channels_private))
                }
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                onClick = {
                    tried = true
                    if (name.isNotBlank()) onCreate(name.trim(), description.trim(), isPrivate)
                },
                modifier = Modifier.testTag(ChannelTags.CREATE_CONFIRM),
            ) {
                Text(stringResource(R.string.channel_create))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.rosters_cancel)) }
        },
    )
}
