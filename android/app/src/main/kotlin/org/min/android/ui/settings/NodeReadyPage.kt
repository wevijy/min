// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.res.Configuration
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.tooling.preview.Preview
import org.min.android.R
import org.min.android.service.NodePing
import org.min.android.service.SetUpNode
import org.min.android.ui.chat.copyMessageText
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.PillButton
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.TonalButton
import org.min.android.ui.components.Trailing
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import org.min.android.uri.endpointHostPort
import org.min.android.uri.nodeDisplayName
import org.min.android.uri.nodeEndpointOf
import uniffi.min_ffi.NodeAdvice
import uniffi.min_ffi.NodeAdviceTopic
import uniffi.min_ffi.NodePackageManager

/** One thing to do on the server, and the command that does it. */
internal data class ServerAdvice(@StringRes val title: Int, @StringRes val body: Int, val command: String)

/**
 * The advice still open on [node]'s server, the commands put together here: a
 * broken-in server must not dictate what a person runs. The ports are numbers;
 * the node's own comes from its checked link.
 */
internal fun serverAdvice(node: SetUpNode): List<ServerAdvice> = buildList {
    if (node.passwordExposed) {
        add(ServerAdvice(R.string.node_advice_password, R.string.node_advice_password_body, "passwd"))
    }
    node.advice.filter { it.good != true }.forEach { add(adviceOn(it, node)) }
}

private fun adviceOn(advice: NodeAdvice, node: SetUpNode): ServerAdvice {
    val su = if (node.asRoot) "" else "sudo "
    val dnf = advice.packageManager == NodePackageManager.DNF
    return when (advice.topic) {
        NodeAdviceTopic.SSH_KEY_ONLY -> ServerAdvice(
            R.string.node_advice_keys,
            if (node.byKey) R.string.node_advice_keys_body else R.string.node_advice_keys_first,
            "printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' | " +
                "${su}tee /etc/ssh/sshd_config.d/00-keys-only.conf && " +
                "(${su}systemctl reload ssh || ${su}systemctl reload sshd)",
        )
        NodeAdviceTopic.GUESSING_BLOCKED -> ServerAdvice(
            R.string.node_advice_guessing,
            R.string.node_advice_guessing_body,
            "$su${if (dnf) "dnf" else "apt"} install fail2ban && ${su}systemctl enable --now fail2ban",
        )
        NodeAdviceTopic.FIREWALL -> ServerAdvice(R.string.node_advice_firewall, R.string.node_advice_firewall_body, firewall(advice, node, su, dnf))
        NodeAdviceTopic.UPDATES -> ServerAdvice(
            R.string.node_advice_updates,
            R.string.node_advice_updates_body,
            if (dnf) {
                "${su}dnf install dnf-automatic && ${su}systemctl enable --now dnf-automatic.timer"
            } else {
                "${su}apt install unattended-upgrades && ${su}dpkg-reconfigure -plow unattended-upgrades"
            },
        )
        NodeAdviceTopic.NO_REBOOT_PENDING -> ServerAdvice(R.string.node_advice_reboot, R.string.node_advice_reboot_body, "${su}reboot")
    }
}

/** Lets in SSH by the port we came by and the one the server names, then the node; only then turns it on. */
private fun firewall(advice: NodeAdvice, node: SetUpNode, su: String, dnf: Boolean): String {
    val ports = listOfNotNull(node.sshPort, advice.sshPort?.toInt(), nodePortOf(node.saved)).distinct()
    return if (dnf) {
        "${su}dnf install firewalld && ${su}systemctl enable --now firewalld && " +
            "${su}firewall-cmd --permanent ${ports.joinToString(" ") { "--add-port=$it/tcp" }} && " +
            "${su}firewall-cmd --reload"
    } else {
        "${su}apt install ufw && ${ports.joinToString("") { "${su}ufw allow $it/tcp && " }}${su}ufw enable"
    }
}

private fun nodePortOf(saved: String): Int? = nodeEndpointOf(saved)?.let(::endpointHostPort)?.second

private fun goodText(topic: NodeAdviceTopic): Int = when (topic) {
    NodeAdviceTopic.SSH_KEY_ONLY -> R.string.node_good_keys
    NodeAdviceTopic.GUESSING_BLOCKED -> R.string.node_good_guessing
    NodeAdviceTopic.FIREWALL -> R.string.node_good_firewall
    NodeAdviceTopic.UPDATES -> R.string.node_good_updates
    NodeAdviceTopic.NO_REBOOT_PENDING -> R.string.node_good_reboot
}

/** The node is in the list: how it answers, my mail on it, and how to protect the server. */
@Composable
internal fun NodeReadyPage(node: SetUpNode, ping: NodePing?, mailHere: Boolean?, actions: NodeSetupActions) {
    SetupText(
        stringResource(if (node.already) R.string.node_setup_ready_already else R.string.node_setup_ready),
        stringResource(R.string.node_setup_ready_body),
    )
    SettingsGroup {
        SettingsRow(
            title = nodeDisplayName(node.saved),
            subtitle = when (ping) {
                null -> stringResource(R.string.node_setup_pinging)
                NodePing.Silent -> stringResource(R.string.net_node_silent)
                is NodePing.Answered ->
                    "${stringResource(R.string.net_node_available)} · ${stringResource(R.string.net_node_ping, ping.ms)}"
            },
            icon = MinIcons.Globe,
            trailing = Trailing.Chevron,
            onClick = actions.onOpenNode,
        )
        if (mailHere != null && node.keepsMessages != false) {
            SettingsRow(
                title = stringResource(R.string.nodes_mail_here),
                subtitle = stringResource(R.string.net_node_link_mail_sub),
                icon = MinIcons.Mail,
                trailing = Trailing.Switch(mailHere),
                onToggle = actions.onMailHere,
            )
        }
    }
    if (ping == NodePing.Silent) {
        SetupNote(
            stringResource(R.string.node_setup_silent),
            stringResource(R.string.node_setup_silent_body, nodePortOf(node.saved)?.toString().orEmpty()),
            said = true,
        ) { TonalButton(stringResource(R.string.node_setup_check_again), actions.onPing) }
    }
    AdviceGroup(node)
    SetupButtons { PillButton(stringResource(R.string.node_setup_done), actions.onFinish, Modifier.fillMaxWidth(), primary = true) }
}

@Composable
private fun AdviceGroup(node: SetUpNode) {
    val open = serverAdvice(node)
    if (open.isNotEmpty()) {
        SettingsGroup(
            label = stringResource(R.string.node_advice_title),
            footer = stringResource(R.string.node_advice_footer),
        ) { open.forEach { AdviceItem(it) } }
    }
    val good = node.advice.filter { it.good == true }
    if (good.isNotEmpty()) {
        SettingsGroup(label = stringResource(R.string.node_good_title)) {
            good.forEach { SettingsRow(title = stringResource(goodText(it.topic)), icon = MinIcons.Check1) }
        }
    }
}

@Composable
private fun AdviceItem(advice: ServerAdvice) {
    val context = LocalContext.current
    Column(Modifier.fillMaxWidth().padding(MinSpacing.s16), verticalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
        Text(stringResource(advice.title), style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
        Text(stringResource(advice.body), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.minColors.text2)
        SelectionContainer {
            Text(
                advice.command,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(MinShapes.card)
                    .background(MaterialTheme.minColors.surface2)
                    .padding(MinSpacing.s12),
            )
        }
        TonalButton(stringResource(R.string.node_advice_copy), { copyMessageText(context, advice.command) }, icon = MinIcons.Copy)
    }
}

private val PREVIEW_NODE = SetUpNode(
    saved = "min://node?h=203.0.113.7&p=24123&w=n1.${"3fa9c27e".repeat(8)}.0-0",
    already = false,
    keepsMessages = true,
    advice = listOf(
        NodeAdvice(NodeAdviceTopic.SSH_KEY_ONLY, false, null, null, null),
        NodeAdvice(NodeAdviceTopic.GUESSING_BLOCKED, false, NodePackageManager.APT, null, null),
        NodeAdvice(NodeAdviceTopic.FIREWALL, false, NodePackageManager.APT, 22u, 24123u),
        NodeAdvice(NodeAdviceTopic.UPDATES, true, null, null, null),
    ),
    asRoot = true,
    byKey = false,
    sshPort = 22,
    passwordExposed = true,
)

@MinPreviews
@Preview(name = "ru-light", widthDp = 360, heightDp = 2000, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, heightDp = 2000, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Preview(name = "ru-light-font1.3", widthDp = 360, heightDp = 2800, locale = "ru", fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun NodeReadyPreview() {
    MinPreviewSurface { Column { NodeReadyPage(PREVIEW_NODE, NodePing.Answered(48), true, NodeSetupActions()) } }
}

@MinPreviews
@Preview(name = "ru-light", widthDp = 360, heightDp = 700, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun NodeReadySilentPreview() {
    MinPreviewSurface {
        Column { NodeReadyPage(PREVIEW_NODE.copy(already = true, advice = emptyList(), passwordExposed = false), NodePing.Silent, null, NodeSetupActions()) }
    }
}
