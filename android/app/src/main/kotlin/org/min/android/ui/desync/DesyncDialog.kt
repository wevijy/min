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
 * A-S1-S4b: глобальный prompt о рассинхронизации MLS-сессии. Виден поверх
 * любого экрана (host'ится в `MinNavGraph` над `NavHost`), потому что
 * `SessionDesyncDetected` может прийти в любой момент. По Reset вызывается
 * [NodeViewModel.resetRatchet] (сброс persisted `mls_state`; новый handshake
 * поднимется при следующей отправке); по «Позже» — [NodeViewModel.dismissDesync].
 * Пока `desyncPrompt == null` — ничего не рисует.
 */
@Composable
fun DesyncDialog(nodeVm: NodeViewModel) {
    val ui by nodeVm.state.collectAsState()
    val prompt = ui.desyncPrompt ?: return
    MinDialog(
        onDismissRequest = { nodeVm.dismissDesync() },
        title = { Text(stringResource(R.string.desync_title)) },
        text = {
            Text(stringResource(R.string.desync_body, prompt.ownEpoch, prompt.peerEpoch))
        },
        confirmButton = {
            DialogPrimaryButton(onClick = { nodeVm.resetRatchet(prompt.peerCredentialPkHex) }) {
                Text(stringResource(R.string.desync_reset))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = { nodeVm.dismissDesync() }) {
                Text(stringResource(R.string.desync_dismiss))
            }
        },
    )
}
