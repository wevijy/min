// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.NodePing
import org.min.android.service.NodeViewModel
import org.min.android.ui.chat.Age
import org.min.android.ui.chat.ageText

/**
 * The node that keeps my mail, for the node list and a node's page.
 * TASK-190: snapshot state, unsealed once off the main thread; a tap moves
 * the switch at once.
 */
internal class MailNodeChoice(
    private val app: MinApp,
    private val nodeVm: NodeViewModel,
    private val scope: CoroutineScope,
) {
    var chosen by mutableStateOf<String?>(null)
        private set

    suspend fun load() {
        chosen = withContext(Dispatchers.IO) { app.propagationNodeHex }
    }

    /** Saved without a restart, for a caller that restarts the node itself. */
    suspend fun save(id: String?) {
        chosen = id
        withContext(Dispatchers.IO) { app.propagationNodeHex = id }
    }

    /** My mail is kept on [id], or on no node ([id] null); the node restarts to read it. */
    fun keepOn(id: String?) {
        scope.launch {
            save(id)
            // `start_combined` rereads config.toml.
            val ui = nodeVm.state.value
            if (ui.wifiOn || ui.bleOn || ui.tcpOn) nodeVm.transport.setTransport(wifi = ui.wifiOn, ble = ui.bleOn)
        }
    }

    fun isChosen(id: String?) = id != null && chosen?.equals(id, ignoreCase = true) == true
}

@Composable
internal fun rememberMailNodeChoice(app: MinApp, nodeVm: NodeViewModel): MailNodeChoice {
    val scope = rememberCoroutineScope()
    val choice = remember { MailNodeChoice(app, nodeVm, scope) }
    LaunchedEffect(choice) { choice.load() }
    return choice
}

/**
 * The active nodes whose TCP link is up. The node reports the peer as a
 * resolved `tcp://ip:port`, so the saved host is resolved off the main thread
 * and matched by address.
 */
@Composable
internal fun rememberLinkedNodes(active: List<String>, peers: Set<String>): Set<String> {
    var linked by remember { mutableStateOf(emptySet<String>()) }
    LaunchedEffect(active, peers) {
        linked = withContext(Dispatchers.IO) { linkedNodes(active, peers) }
    }
    return linked
}

/**
 * TASK-718: a saved node's state in words: connected or not, how fast it
 * answers ([ping]), when it was last [seen], what it does for me.
 */
@Composable
internal fun nodeStateText(
    local: Boolean,
    verified: Boolean,
    active: Boolean,
    linked: Boolean,
    ping: NodePing? = null,
    seen: Age? = null,
    mailHere: Boolean = false,
): String {
    val connected = active && linked
    val state = when {
        connected -> R.string.net_node_connected
        active -> R.string.net_node_no_link
        ping is NodePing.Answered -> R.string.net_node_available
        ping is NodePing.Silent -> R.string.net_node_silent
        local -> R.string.net_node_local_saved
        else -> R.string.net_node_saved
    }
    return buildList {
        add(stringResource(state))
        if (ping is NodePing.Answered) add(stringResource(R.string.net_node_ping, ping.ms))
        if (!connected && seen != null) add(stringResource(R.string.net_node_seen, ageText(seen)))
        if (mailHere) add(stringResource(R.string.net_node_keeps_mail))
        if (!verified) add(stringResource(R.string.net_node_unverified))
    }.joinToString(" · ")
}

/** Whether the shown address is this phone itself. */
internal fun isLocalNode(addr: String): Boolean = addr.substringBefore(':').let {
    it == "localhost" || it == "::1" || it.startsWith("127.")
}
