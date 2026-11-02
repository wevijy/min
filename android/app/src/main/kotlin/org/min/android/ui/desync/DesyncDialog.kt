// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.desync

import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog

/**
 * A-S1-S4b: the global prompt about a desync of the MLS session. Visible over
 * any screen (hosted in `MinNavGraph` above the `NavHost`), because
 * `SessionDesyncDetected` can arrive at any moment. On Reset [PeerSignals.resetRatchet]
 * is called (it resets the persisted `mls_state`; a new handshake
 * starts at the next send); on "Later" — [PeerSignals.dismissDesync].
 * While `desyncPrompt == null` it draws nothing.
 */
@Composable
fun DesyncDialog(nodeVm: NodeViewModel) {
    val ui by nodeVm.state.collectAsState()
    val prompt = ui.desyncPrompt ?: return
    DesyncContent(
        peerName = prompt.peerName,
        onReset = { nodeVm.signals.resetRatchet(prompt.peerCredentialPkHex) },
        onLater = { nodeVm.signals.dismissDesync() },
    )
}

/** The prompt itself; TASK-556: it names [peerName], since it can rise over any screen. */
@Composable
internal fun DesyncContent(peerName: String, onReset: () -> Unit, onLater: () -> Unit) {
    MinDialog(
        onDismissRequest = onLater,
        title = { Text(stringResource(R.string.desync_title, peerName)) },
        text = {
            Text(stringResource(R.string.desync_body, peerName))
        },
        confirmButton = {
            DialogPrimaryButton(onClick = onReset) {
                Text(stringResource(R.string.desync_reset))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onLater) {
                Text(stringResource(R.string.desync_dismiss))
            }
        },
    )
}
