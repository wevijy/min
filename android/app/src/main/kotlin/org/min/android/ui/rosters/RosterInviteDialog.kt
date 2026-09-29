// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.rosters

import androidx.compose.foundation.layout.Column
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.launch
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog

/**
 * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: global accept/decline prompt for
 * invites a roster owner pushed to us instead of a QR code or share link.
 * Hosted in `MinNavGraph` next to `DesyncDialog`, above any screen, because
 * `RosterInviteReceived` can arrive at any time. Shows the first of
 * `NodeUiState.pendingRosterInvites`; the rest wait their turn. Accept calls
 * the same [NodeViewModel.rosterAccept] a QR invite uses (same bytes), which
 * joins locally and sends the join request to the owner; decline just drops
 * the prompt and the owner is not told.
 */
@Composable
fun RosterInviteDialog(nodeVm: NodeViewModel) {
    val ui by nodeVm.state.collectAsState()
    val invite = ui.pendingRosterInvites.firstOrNull() ?: return
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val scope = rememberCoroutineScope()
    var error by remember(invite.rosterIdHex) { mutableStateOf<String?>(null) }

    MinDialog(
        onDismissRequest = { },
        // Must be answered: accept or decline, as with the old AlertDialog.
        dismissible = false,
        title = { Text(stringResource(R.string.rosters_invite_prompt_title)) },
        text = {
            Column {
                Text(stringResource(R.string.rosters_invite_prompt_body, invite.name))
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            DialogPrimaryButton(onClick = {
                val identity = app.activeIdentity
                if (identity.isNullOrBlank()) {
                    error = "no active identity"
                    return@DialogPrimaryButton
                }
                scope.launch {
                    try {
                        nodeVm.rosterAccept(identity, invite.inviteBytes)
                        nodeVm.refreshRosters()
                        nodeVm.dismissRosterInvite(invite.rosterIdHex)
                    } catch (t: Throwable) {
                        error = t.message ?: "accept failed"
                    }
                }
            }) {
                Text(stringResource(R.string.rosters_invite_accept))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = { nodeVm.dismissRosterInvite(invite.rosterIdHex) }) {
                Text(stringResource(R.string.rosters_invite_decline))
            }
        },
    )
}
