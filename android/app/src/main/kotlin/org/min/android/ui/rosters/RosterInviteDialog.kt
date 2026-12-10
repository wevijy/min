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
import org.min.android.service.newerAppNotice
import org.min.android.ui.chats.shownRosterInvite
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import timber.log.Timber

/**
 * `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: global accept/decline prompt for
 * invites a roster owner pushed to us instead of a QR code or share link.
 * Hosted in `MinNavGraph` next to `DesyncDialog`, above any screen, because
 * `RosterInviteReceived` can arrive at any time. Shows the first of
 * `NodeUiState.pendingRosterInvites`; the rest wait their turn. Accept calls
 * the same [RosterActions.rosterAccept] a QR invite uses (same bytes), which
 * joins locally and sends the join request to the owner; decline just drops
 * the prompt and the owner is not told.
 */
@Composable
fun RosterInviteDialog(nodeVm: NodeViewModel) {
    val ui by nodeVm.state.collectAsState()
    // TASK-455: no prompt while groups and channels are hidden.
    val invite = shownRosterInvite(ui.pendingRosterInvites) ?: return
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    RosterInvitePrompt(
        inviteKey = invite.rosterIdHex,
        name = invite.name,
        onAccept = accept@{
            val identity = app.activeIdentity
            if (identity.isNullOrBlank()) return@accept R.string.id_err_no_profile
            nodeVm.rosters.rosterAccept(identity, invite.inviteBytes)
            nodeVm.rosters.refreshRosters()
            nodeVm.rosters.dismissRosterInvite(invite.rosterIdHex)
            null
        },
        onDecline = { nodeVm.rosters.dismissRosterInvite(invite.rosterIdHex) },
    )
}

/**
 * The invite prompt itself. [onAccept] returns a string resource to show as
 * the error, or null on success.
 *
 * TASK-190: while an accept runs both buttons are off, so a second tap
 * cannot accept the same invite again; errors are string resources and the
 * technical cause goes to the log.
 */
@Composable
internal fun RosterInvitePrompt(
    inviteKey: String,
    name: String,
    onAccept: suspend () -> Int?,
    onDecline: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var error by remember(inviteKey) { mutableStateOf<Int?>(null) }
    var busy by remember(inviteKey) { mutableStateOf(false) }

    MinDialog(
        onDismissRequest = { },
        // Must be answered: accept or decline, as with the old AlertDialog.
        dismissible = false,
        title = { Text(stringResource(R.string.rosters_invite_prompt_title)) },
        text = {
            Column {
                Text(stringResource(R.string.rosters_invite_prompt_body, name))
                error?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            DialogPrimaryButton(enabled = !busy, onClick = {
                // Set before the launch: two taps in one frame both see it.
                if (busy) return@DialogPrimaryButton
                busy = true
                error = null
                scope.launch {
                    try {
                        error = onAccept()
                    } catch (t: Throwable) {
                        Timber.w(t, "roster invite accept failed")
                        error = newerAppNotice(t, R.string.rosters_err_accept)
                    } finally {
                        busy = false
                    }
                }
            }) {
                Text(stringResource(R.string.rosters_invite_accept))
            }
        },
        dismissButton = {
            DialogGhostButton(enabled = !busy, onClick = onDecline) {
                Text(stringResource(R.string.rosters_invite_decline))
            }
        },
    )
}
