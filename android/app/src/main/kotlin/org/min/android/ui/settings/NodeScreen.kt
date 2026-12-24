// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.NodePing
import org.min.android.service.NodeViewModel
import org.min.android.service.notice
import org.min.android.service.pingNode
import org.min.android.ui.chat.copyMessageText
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.KeptInput
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinTextField
import org.min.android.ui.components.QrImage
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.Trailing
import org.min.android.ui.components.rememberKeptInput
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import org.min.android.uri.endpointHostPort
import org.min.android.uri.nodeDisplayName
import org.min.android.uri.nodeEndpointOf
import org.min.android.uri.nodeExpectIdOf
import org.min.android.uri.nodeIsVerified
import org.min.android.uri.nodeKeyOf
import org.min.android.uri.nodeProfilesOf
import org.min.android.uri.nodeShareLink
import org.min.android.uri.nodeWithAddress

/**
 * TASK-878 (decided 2026-12-24, as a proxy's page in Telegram): one saved [node] —
 * connect it, keep mail on it, change its address, share it, remove it.
 * [node] is `null` once the process was killed and the page restored: the
 * link is not in the saved state, so the page closes.
 */
@Composable
fun NodeScreen(node: String?, nodeVm: NodeViewModel, onBack: () -> Unit, onMoved: (String) -> Unit) {
    val app = MinApp.from(LocalContext.current)
    if (node == null) {
        LaunchedEffect(Unit) { onBack() }
        return
    }
    val ui by nodeVm.state.collectAsState()
    val mail = rememberMailNodeChoice(app, nodeVm)
    val active = node in ui.activeNodes
    val linked = node in rememberLinkedNodes(ui.activeNodes, ui.peers)
    // Measured when the page opens and when the link comes up or goes.
    var ping by remember(node) { mutableStateOf<NodePing?>(null) }
    LaunchedEffect(node, linked) { ping = pingNode(node) }
    val id = nodeExpectIdOf(node)

    NodePage(
        node = node,
        active = active,
        linked = linked,
        ping = ping,
        mailHere = id?.let(mail::isChosen),
        onBack = onBack,
        onActive = { on ->
            if (on) nodeVm.transport.connect(node) else nodeVm.transport.disconnect(node)
        },
        onMailHere = { on -> mail.keepOn(if (on) id else null) },
        onSave = { moved ->
            when {
                moved != node && moved in app.nodeAddresses -> R.string.net_node_duplicate
                else -> {
                    // `false`: the node itself told a new address meanwhile.
                    if (nodeVm.transport.replace(node, moved)) onMoved(moved) else onBack()
                    null
                }
            }
        },
        onDelete = {
            if (active) nodeVm.transport.disconnect(node)
            app.nodeAddresses = app.nodeAddresses - node
            onBack()
        },
    )
}

/** The page itself. [onSave] takes the node at its new address and says why it is refused. */
@Composable
internal fun NodePage(
    node: String,
    active: Boolean,
    linked: Boolean,
    ping: NodePing?,
    /** `null`: the node keeps no mail. */
    mailHere: Boolean?,
    onBack: () -> Unit,
    onActive: (Boolean) -> Unit,
    onMailHere: (Boolean) -> Unit,
    onSave: (String) -> Int?,
    onDelete: () -> Unit,
) {
    val address = rememberAddressInput(node)
    var sharing by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf(false) }
    // TASK-558: an address typed and not saved is not thrown away in silence.
    var leaving by remember { mutableStateOf(false) }
    val leave = { if (address.changed) leaving = true else onBack() }
    BackHandler(enabled = address.changed) { leaving = true }

    Column(modifier = Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        ScreenHeader(title = stringResource(R.string.node_title), onBack = leave)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            SettingsGroup {
                val name = nodeDisplayName(node)
                SettingsRow(
                    title = name,
                    subtitle = nodeStateText(isLocalNode(name), nodeIsVerified(node), active, linked, ping),
                    subtitleColor = if (active && linked) MaterialTheme.minColors.okInk else MaterialTheme.minColors.text2,
                    icon = MinIcons.Globe,
                    trailing = Trailing.Switch(active),
                    onToggle = onActive,
                )
                if (mailHere != null) {
                    SettingsRow(
                        title = stringResource(R.string.nodes_mail_here),
                        subtitle = stringResource(R.string.net_node_link_mail_sub),
                        icon = MinIcons.Mail,
                        trailing = Trailing.Switch(mailHere),
                        onToggle = onMailHere,
                    )
                }
            }
            AddressGroup(node, address, onSave)
            SettingsGroup {
                SettingsRow(
                    title = stringResource(R.string.node_share),
                    icon = MinIcons.Share,
                    onClick = { sharing = true },
                )
                SettingsRow(
                    title = stringResource(R.string.net_node_delete_cd),
                    icon = MinIcons.Trash,
                    titleColor = MaterialTheme.colorScheme.error,
                    iconTint = MaterialTheme.colorScheme.error,
                    onClick = { deleting = true },
                )
            }
            Spacer(Modifier.height(MinSpacing.s20))
        }
    }

    if (sharing) nodeShareLink(node)?.let { link -> NodeShareDialog(link) { sharing = false } }
    if (deleting) {
        // §3.8.2 item 4: removing a node is confirmed — the others keep the link.
        ConfirmStopDialog(
            title = stringResource(R.string.net_node_delete_title),
            body = stringResource(R.string.net_node_delete_body),
            confirmLabel = stringResource(R.string.net_node_delete_confirm),
            onConfirm = {
                deleting = false
                onDelete()
            },
            onDismiss = { deleting = false },
        )
    }
    if (leaving) {
        ConfirmStopDialog(
            title = stringResource(R.string.form_discard_title),
            confirmLabel = stringResource(R.string.form_discard),
            cancelLabel = stringResource(R.string.form_keep_editing),
            onConfirm = {
                leaving = false
                address.reset()
                onBack()
            },
            onDismiss = { leaving = false },
        )
    }
}

/** What is typed in the two address fields; outlives a rotation (TASK-633). */
private class AddressInput(
    private val savedHost: String,
    private val savedPort: String,
    private val hostText: KeptInput,
    private val portText: KeptInput,
) {
    var host: String
        get() = hostText.text ?: savedHost
        set(value) { hostText.text = value }
    var port: String
        get() = portText.text ?: savedPort
        set(value) { portText.text = value }
    val changed get() = host.trim() != savedHost || port.trim() != savedPort

    fun reset() {
        hostText.clear()
        portText.clear()
    }
}

@Composable
private fun rememberAddressInput(node: String): AddressInput {
    val host = rememberKeptInput("node-host")
    val port = rememberKeptInput("node-port")
    return remember(node) {
        val (savedHost, savedPort) = nodeEndpointOf(node)?.let(::endpointHostPort) ?: (node to "")
        AddressInput(savedHost, savedPort.toString(), host, port)
    }
}

/** The address, to be changed in place; the key and the spare addresses, to be seen. */
@Composable
private fun AddressGroup(node: String, address: AddressInput, onSave: (String) -> Int?) {
    var refusal by remember(node) { mutableStateOf<Int?>(null) }
    val focus = LocalFocusManager.current
    val key = nodeKeyOf(node)
    val footer = if (key != null) R.string.node_address_footer else R.string.net_node_unverified_note
    SettingsGroup(label = stringResource(R.string.node_address), footer = stringResource(footer)) {
        Column(Modifier.padding(MinSpacing.s16), verticalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
            MinTextField(
                value = address.host,
                onValueChange = {
                    address.host = it
                    refusal = null
                },
                singleLine = true,
                label = { Text(stringResource(R.string.node_server)) },
                isError = refusal != null,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                modifier = Modifier.fillMaxWidth(),
            )
            MinTextField(
                value = address.port,
                onValueChange = {
                    address.port = it
                    refusal = null
                },
                singleLine = true,
                label = { Text(stringResource(R.string.node_port)) },
                isError = refusal != null,
                supportingText = refusal?.let { { Text(stringResource(it)) } },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth(),
            )
            if (address.changed) {
                DialogPrimaryButton(onClick = {
                    val moved = nodeWithAddress(node, address.host, address.port)
                    refusal = if (moved == null) R.string.node_address_invalid else onSave(moved)
                    if (refusal == null) {
                        address.reset()
                        // The keyboard hides the rows below; the edit is over.
                        focus.clearFocus()
                    }
                }) { Text(stringResource(R.string.node_save)) }
            }
        }
        if (key != null) {
            SettingsRow(
                title = stringResource(R.string.node_key),
                subtitle = "${key.take(KEY_ENDS)}…${key.takeLast(KEY_ENDS)}",
                icon = MinIcons.Key,
            )
        }
        val spare = nodeProfilesOf(node).drop(1).map { it.endpoint() }.distinct()
        if (spare.isNotEmpty()) {
            SettingsRow(
                title = stringResource(R.string.node_spare),
                subtitle = spare.joinToString("\n"),
                icon = MinIcons.Mesh,
            )
        }
    }
}

/** Characters of the node key shown from each end: enough to compare two by eye. */
private const val KEY_ENDS = 8

/** The QR another phone scans in "Add node", and the same link as text. */
@Composable
private fun NodeShareDialog(link: String, onDismiss: () -> Unit) {
    val context = LocalContext.current
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.node_share)) },
        text = { NodeShareBody(link) },
        confirmButton = {
            DialogPrimaryButton(onClick = {
                sendNodeLink(context, link)
                onDismiss()
            }) { Text(stringResource(R.string.node_share_send)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = {
                copyMessageText(context, link)
                onDismiss()
            }) { Text(stringResource(R.string.node_share_copy)) }
        },
    )
}

@Composable
private fun NodeShareBody(link: String) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        // White in both themes: a scanner needs the light field around the code.
        Box(Modifier.widthIn(max = ShareQrMax).fillMaxWidth().aspectRatio(1f).clip(MinShapes.qrCard).background(Color.White)) {
            QrImage(content = link, modifier = Modifier.fillMaxSize().padding(MinSpacing.s8))
        }
        Text(stringResource(R.string.node_share_body))
    }
}

private val ShareQrMax = 280.dp

private fun sendNodeLink(context: Context, link: String) {
    val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, link)
    runCatching {
        context.startActivity(Intent.createChooser(send, context.getString(R.string.node_share)))
    }.onFailure { MinApp.from(context).notice(R.string.node_share_failed) }
}

private val PREVIEW_NODE = "min://node?h=203.0.113.7&p=24123&w=n1.${"3fa9c27e".repeat(8)}.0-0&n=Kolya"

@MinPreviews
@Preview(name = "ru-light", widthDp = 360, heightDp = 800, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, heightDp = 800, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Preview(name = "ru-light-font1.3", widthDp = 360, heightDp = 1100, locale = "ru", fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun NodePagePreview() {
    MinPreviewSurface {
        NodePage(
            node = PREVIEW_NODE, active = true, linked = true, ping = NodePing.Answered(48), mailHere = true,
            onBack = {}, onActive = {}, onMailHere = {}, onSave = { null }, onDelete = {},
        )
    }
}

@Preview(name = "ru-light", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun NodeShareBodyPreview() {
    MinPreviewSurface { Column(Modifier.padding(MinSpacing.s16)) { NodeShareBody(PREVIEW_NODE) } }
}
