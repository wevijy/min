// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog

/**
 * TASK-361: the global prompt "a peer asks for a bug report", hosted in
 * `MinNavGraph` next to `DesyncDialog`, since the request can arrive over
 * any screen. Review shows the pair report under the request's code
 * ([BugReportHost]); nothing leaves without the Share there.
 */
@Composable
fun DiagPairDialog(nodeVm: NodeViewModel) {
    val ui by nodeVm.state.collectAsState()
    var request by remember { mutableStateOf<BugReportRequest?>(null) }
    BugReportHost(request, onDone = { request = null })
    val ask = ui.diagPairAsk ?: return
    MinDialog(
        onDismissRequest = { nodeVm.signals.dismissDiagPair() },
        title = { Text(stringResource(R.string.diag_pair_title)) },
        text = { Text(stringResource(R.string.diag_pair_body, ask.peerName)) },
        confirmButton = {
            DialogPrimaryButton(onClick = {
                request = BugReportRequest(PairCode(ask.code, ask.peerHashHex))
                nodeVm.signals.dismissDiagPair()
            }) {
                Text(stringResource(R.string.diag_pair_review))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = { nodeVm.signals.dismissDiagPair() }) {
                Text(stringResource(R.string.diag_pair_later))
            }
        },
    )
}
