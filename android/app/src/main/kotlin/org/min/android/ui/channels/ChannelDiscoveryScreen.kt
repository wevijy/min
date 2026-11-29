// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.channels

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.uri.ChannelUri
import org.min.android.channel.FoundChannel
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.service.messageFor
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.FOREIGN_NAME_MAX_LINES
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.QrImage
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.switchRow
import org.min.android.channel.visibleChannels

/**
 * CHANNEL-S4: channels this node found — heard in announces, read
 * from a propagation node's catalog, or handed over by a link. A stranger's
 * channel stays hidden until the toggle ([visibleChannels]); a tap on a
 * channel with its card opens it, "Share" shows its link and QR.
 *
 * Above them, the channels this node hosts and the button that
 * creates one.
 */
@Composable
fun ChannelDiscoveryScreen(
    nodeVm: NodeViewModel,
    onBack: () -> Unit,
    onOpenChannel: (channelHex: String) -> Unit = {},
    /** TASK-556: "New channel" lands here with the create form already open. */
    startCreating: Boolean = false,
) {
    val ui by nodeVm.state.collectAsState()
    var showStrangers by rememberSaveable { mutableStateOf(false) }
    var link by remember { mutableStateOf("") }
    var linkInvalid by remember { mutableStateOf(false) }
    var sharing by remember { mutableStateOf<Pair<String, String>?>(null) }
    var creating by rememberSaveable { mutableStateOf(startCreating) }

    LaunchedEffect(Unit) {
        nodeVm.channels.refreshFoundChannels()
        nodeVm.channels.refreshHostedChannels()
    }

    val channels =
        visibleChannels(ui.foundChannels, nodeVm.contacts::isContact, showStrangers, ui.hiddenChannels)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.channels_find), onBack = onBack)
        LazyColumn(modifier = Modifier.fillMaxSize()) {
            item {
                SectionTitle(stringResource(R.string.channels_mine))
                MinRow(
                    title = stringResource(R.string.channel_create_title),
                    dense = true,
                    onClick = { creating = true },
                )
                ui.channelError.messageFor(null)?.let { ErrorText(stringResource(it)) }
            }
            items(ui.hostedChannels, key = { "mine-" + it.channelHex }) { channel ->
                MinRow(
                    title = channel.name,
                    titleMaxLines = FOREIGN_NAME_MAX_LINES,
                    subtitle = buildList {
                        if (channel.isPrivate) add(stringResource(R.string.channels_private))
                        add(channel.channelHex.take(16))
                    }.joinToString(" · "),
                    onClick = { onOpenChannel(channel.channelHex) },
                    right = {
                        TextButton(onClick = { sharing = channel.channelHex to channel.cardHashHex }) {
                            Text(stringResource(R.string.channel_share))
                        }
                    },
                )
            }
            item {
                MinRow(
                    title = stringResource(R.string.channels_show_strangers),
                    modifier = Modifier.switchRow(on = showStrangers) { showStrangers = it },
                    subtitle = stringResource(R.string.channels_show_strangers_hint),
                    right = { Switch(checked = showStrangers, onCheckedChange = null) },
                )
                if (ui.hiddenChannels.isNotEmpty()) {
                    MinRow(
                        title = stringResource(R.string.channels_hidden_count, ui.hiddenChannels.size),
                        dense = true,
                        right = {
                            TextButton(onClick = nodeVm.channels::unhideAllChannels) {
                                Text(stringResource(R.string.channels_unhide))
                            }
                        },
                    )
                }
            }
            item {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
                ) {
                    OutlinedTextField(
                        value = link,
                        onValueChange = {
                            link = it
                            linkInvalid = false
                        },
                        label = { Text(stringResource(R.string.channels_link_label)) },
                        isError = linkInvalid,
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(onClick = {
                        if (nodeVm.channels.introduceChannel(link)) link = "" else linkInvalid = true
                    }) {
                        Text(stringResource(R.string.channels_link_add))
                    }
                }
                if (linkInvalid) {
                    ErrorText(stringResource(R.string.channels_link_invalid))
                }
                ui.channelDiscoveryError?.let { ErrorText(stringResource(it)) }
            }
            if (ui.propagationNodes.isNotEmpty()) {
                item {
                    SectionTitle(stringResource(R.string.channels_catalog_title))
                }
                items(ui.propagationNodes, key = { "pn-" + it.destinationHashHex }) { node ->
                    MinRow(
                        title = node.name.takeIf { it.isNotBlank() }
                            ?: node.destinationHashHex.take(8),
                        titleMaxLines = FOREIGN_NAME_MAX_LINES,
                        subtitle = node.destinationHashHex.take(16),
                        subtitleMaxLines = 1,
                        dense = true,
                        right = {
                            val asked = node.destinationHashHex in ui.channelDiscoveryFetching
                            TextButton(
                                enabled = !asked,
                                onClick = { nodeVm.channels.fetchChannelCatalog(node.destinationHashHex) },
                            ) {
                                Text(
                                    stringResource(
                                        if (asked) R.string.channels_fetching else R.string.channels_catalog_fetch,
                                    ),
                                )
                            }
                        },
                    )
                }
            }
            item { SectionTitle(stringResource(R.string.channels_find)) }
            if (channels.isEmpty()) {
                item { SectionTitle(stringResource(R.string.channels_empty)) }
            }
            items(channels, key = { it.channelHex }) { channel ->
                MinRow(
                    title = channel.name.ifBlank { channel.channelHex.take(8) },
                    titleMaxLines = FOREIGN_NAME_MAX_LINES,
                    subtitle = channelSubtitle(channel),
                    onClick = if (channel.hasCard) {
                        { onOpenChannel(channel.channelHex) }
                    } else {
                        { sharing = channel.channelHex to channel.cardHashHex }
                    },
                    right = if (channel.hasCard) {
                        {
                            TextButton(onClick = {
                                sharing = channel.channelHex to channel.cardHashHex
                            }) {
                                Text(stringResource(R.string.channel_share))
                            }
                        }
                    } else {
                        {
                            val asked = channel.channelHex in ui.channelDiscoveryFetching
                            TextButton(enabled = !asked, onClick = { nodeVm.channels.fetchChannelCard(channel) }) {
                                Text(
                                    stringResource(
                                        if (asked) R.string.channels_fetching else R.string.channels_fetch_card,
                                    ),
                                )
                            }
                        }
                    },
                )
            }
        }
    }

    if (creating) {
        CreateChannelDialog(
            onDismiss = {
                creating = false
                // Came for the form only: closing it goes back where "New channel" was.
                if (startCreating) onBack()
            },
            onCreate = { name, description, isPrivate ->
                creating = false
                nodeVm.channels.createChannel(name, description, isPrivate)
            },
        )
    }

    sharing?.let { (channelHex, cardHashHex) ->
        val uri = ChannelUri(channelHex, cardHashHex).format()
        MinDialog(
            onDismissRequest = { sharing = null },
            title = { Text(stringResource(R.string.channels_share_title)) },
            text = {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    QrImage(content = uri)
                    SelectionContainer { Text(uri, style = MaterialTheme.typography.bodySmall) }
                }
            },
            confirmButton = {
                DialogGhostButton(onClick = { sharing = null }) {
                    Text(stringResource(R.string.channels_close))
                }
            },
            dismissButton = if (ui.hostedChannels.none { it.channelHex == channelHex }) {
                {
                    DialogGhostButton(onClick = {
                        sharing = null
                        nodeVm.channels.setChannelHidden(channelHex, true)
                    }) {
                        Text(stringResource(R.string.channels_hide))
                    }
                }
            } else {
                null
            },
        )
    }
}

@Composable
private fun channelSubtitle(channel: FoundChannel): String {
    val parts = buildList {
        if (channel.isPrivate) add(stringResource(R.string.channels_private))
        if (channel.introduced) add(stringResource(R.string.channels_introduced))
        if (!channel.hasCard) add(stringResource(R.string.channels_no_card))
        add(channel.channelHex.take(16))
    }
    return parts.joinToString(" · ")
}

@Composable
private fun SectionTitle(text: String) {
    Text(
        text = text,
        color = MaterialTheme.colorScheme.onBackground,
        style = MaterialTheme.typography.labelLarge,
        modifier = Modifier.padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
    )
}

@Composable
private fun ErrorText(text: String) {
    Text(
        text = text,
        color = MaterialTheme.colorScheme.error,
        style = MaterialTheme.typography.bodySmall,
        modifier = Modifier.padding(horizontal = MinSpacing.s16),
    )
}
