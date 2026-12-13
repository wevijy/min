// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.res.Configuration
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.tooling.preview.Preview
import org.min.android.R
import org.min.android.identity.AddressWidth
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import org.min.android.uri.NodeUri
import org.min.android.uri.endpoint
import org.min.android.uri.nodeIsVerified

/**
 * TASK-718: the mail box of the add-node dialog starts unticked. A box ticked
 * in advance is not a choice the person made (the reasoning that turned down
 * variant A of the internet choice, TASK-659). A maintainer assumption, not a user
 * decision (plan question 7): flipping it is this one line.
 */
internal const val MAIL_HERE_DEFAULT = false

/** TASK-718: what opening a `min://node` link offers the person. */
internal sealed interface NodeLinkOffer {
    /** A valid link not in the list yet: the dialog shows its fields. */
    data class Add(val link: String, val uri: NodeUri) : NodeLinkOffer

    /** The link does not parse: said plainly, nothing is added. */
    data object Broken : NodeLinkOffer

    /** The same link is in the list already: nothing is added twice. */
    data object Known : NodeLinkOffer
}

/**
 * TASK-718: the offer for an opened link [raw] against the saved [nodes].
 * The same rules as the paste dialog: a link that does not parse never
 * reaches the list, and a duplicate is the same saved string.
 */
internal fun nodeLinkOffer(raw: String, nodes: List<String>): NodeLinkOffer {
    val link = raw.trim()
    val uri = NodeUri.parse(link) ?: return NodeLinkOffer.Broken
    if (link in nodes) return NodeLinkOffer.Known
    return NodeLinkOffer.Add(link, uri)
}

/**
 * TASK-718: the mail node the person chose while adding [link], as the hex
 * of its `id`. `null`: the box was left unticked, or the link names no mail
 * node — the chosen mail node then stays as it was. Never chosen silently:
 * `PROP-ACK-MVP` forbids trusting a node by default.
 */
internal fun mailNodeChoice(link: String, mailHere: Boolean): String? {
    if (!mailHere) return null
    return NodeUri.parse(link.trim())?.id
}

/**
 * TASK-718: the dialog an opened `min://node` link lands on. Shows what the
 * link says — the address and who signed it — and, for a node that keeps
 * mail, the explicit choice to keep mine there. [onConfirm] gets that choice.
 */
@Composable
internal fun NodeLinkDialog(
    offer: NodeLinkOffer.Add,
    onDismiss: () -> Unit,
    onConfirm: (mailHere: Boolean) -> Unit,
) {
    // Plain `remember`, as the link it belongs to (NetSettingsScreen).
    var mailHere by remember(offer.link) { mutableStateOf(MAIL_HERE_DEFAULT) }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.net_node_link_title)) },
        text = { NodeLinkFields(offer, mailHere, onMailHere = { mailHere = it }) },
        confirmButton = {
            DialogPrimaryButton(onClick = { onConfirm(mailHere) }) {
                Text(stringResource(R.string.net_add_confirm))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.net_add_cancel)) }
        },
    )
}

/** What the link says, and the mail choice for a node that keeps mail. */
@Composable
private fun NodeLinkFields(offer: NodeLinkOffer.Add, mailHere: Boolean, onMailHere: (Boolean) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
        LinkField(stringResource(R.string.net_node_link_address), offer.uri.endpoint())
        if (offer.uri.label.isNotEmpty()) {
            LinkField(stringResource(R.string.net_node_link_from), offer.uri.label)
        }
        if (!nodeIsVerified(offer.link)) {
            Text(
                stringResource(R.string.net_node_unverified_note),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        if (offer.uri.id != null) {
            MailHereRow(checked = mailHere, onChange = onMailHere)
        }
    }
}

/** TASK-718: a link that adds nothing — broken, or already in the list — says why. */
@Composable
internal fun NodeLinkRefusal(offer: NodeLinkOffer, onDismiss: () -> Unit) {
    val (title, body) = when (offer) {
        NodeLinkOffer.Known -> R.string.net_node_link_known_title to R.string.net_node_duplicate
        else -> R.string.net_node_link_broken_title to R.string.net_node_link_broken
    }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(title)) },
        text = { Text(stringResource(body)) },
        confirmButton = {
            DialogPrimaryButton(onClick = onDismiss) { Text(stringResource(R.string.settings_info_ok)) }
        },
    )
}

/** One field the link carries: its name over its value. */
@Composable
private fun LinkField(name: String, value: String) {
    Column {
        Text(name, color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.labelMedium)
        Text(value, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.bodyLarge)
    }
}

/** The mail choice: the whole row is one checkbox, one focus stop. */
@Composable
private fun MailHereRow(checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .toggleable(value = checked, role = Role.Checkbox, onValueChange = onChange),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        Checkbox(checked = checked, onCheckedChange = null)
        Column(modifier = Modifier.weight(1f)) {
            Text(
                stringResource(R.string.net_node_link_mail),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
            )
            Spacer(Modifier.height(MinSpacing.s2))
            Text(
                stringResource(R.string.net_node_link_mail_sub),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(end = MinSpacing.s8),
            )
        }
    }
}

/** A link of a node with a mail role, signed "Kolya", as the dialog shows it. */
private val PREVIEW_OFFER = nodeLinkOffer(
    "min://node?h=203.0.113.7&p=4242&id=${"5e".repeat(AddressWidth.BYTES)}&n=Kolya",
    emptyList(),
) as NodeLinkOffer.Add

/** The dialog's body; a sheet does not render in a preview. */
@MinPreviews
@Preview(name = "ru-light", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun NodeLinkFieldsPreview() {
    MinPreviewSurface {
        Column(Modifier.padding(MinSpacing.s16)) {
            NodeLinkFields(PREVIEW_OFFER, mailHere = MAIL_HERE_DEFAULT, onMailHere = {})
        }
    }
}
