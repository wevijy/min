// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.rosters

import androidx.compose.ui.semantics.Role
import androidx.activity.compose.rememberLauncherForActivityResult
import org.min.android.service.newerAppNotice
import org.min.android.ui.theme.MinSpacing
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.launch
import org.min.android.MinApp
import org.min.android.qr.PortraitCaptureActivity
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.ErrorNote
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader
import uniffi.min_ffi.FfiRosterPolicy
import uniffi.min_ffi.FfiRosterRole
import timber.log.Timber
import uniffi.min_ffi.RosterInfo

/**
 * UI-1/UI-2 (GROUP roster track) — list of owned+joined rosters
 * + scan of the invite QR (accept). The old owner-only channel is removed: channels are
 * created on the discovery screen. Tapping a row → [RosterViewScreen]
 * (UI-3, feed + composer); members/invite/delete are available there via the
 * 3-dot menu in the header.
 *
 * UX-bug-1: subscribed to [NodeUiState.rostersChangedTick] — on incoming
 * roster-membership-change events (`RosterMemberLeft` /
 * `RosterMemberRemoved` / `RosterRemovedSelf`) the screen re-reads the list;
 * otherwise an entry could "disappear" from the UI without re-entering Settings.
 */
@Composable
fun RostersScreen(
    nodeVm: NodeViewModel,
    onBack: () -> Unit,
    onOpenRoster: (rosterIdHex: String, rosterName: String) -> Unit,
    onOpenDiscovery: () -> Unit = {},
) {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val activeIdentity = app.activeIdentity ?: ""
    val scope = rememberCoroutineScope()
    val state by nodeVm.state.collectAsState()

    var rosters by remember { mutableStateOf<List<RosterInfo>>(emptyList()) }
    // TASK-190: a string resource; the technical cause goes to the log.
    var loadError by remember { mutableStateOf<Int?>(null) }

    fun reload() {
        if (activeIdentity.isEmpty()) return
        scope.launch {
            try {
                val list = nodeVm.rosters.rosterList(activeIdentity)
                rosters = list
                loadError = null
                // UX-unified: keep NodeUiState.rosters in sync after
                // create/accept; otherwise the main feed would see the change
                // only after the next roster-membership event.
                nodeVm.rosters.refreshRosters()
            } catch (t: Throwable) {
                Timber.w(t, "roster list load failed")
                loadError = newerAppNotice(t, R.string.rosters_err_load)
            }
        }
    }

    LaunchedEffect(activeIdentity, state.rostersChangedTick) { reload() }

    val scanPrompt = stringResource(R.string.rosters_scan_prompt)
    val scanLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val scanned = result.contents ?: return@rememberLauncherForActivityResult
        val bytes = parseRosterUri(scanned)
        if (bytes == null) {
            loadError = R.string.rosters_scan_invalid
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            try {
                nodeVm.rosters.rosterAccept(activeIdentity, bytes)
                reload()
            } catch (t: Throwable) {
                Timber.w(t, "roster accept from QR failed")
                loadError = newerAppNotice(t, R.string.rosters_err_accept)
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(
            title = stringResource(R.string.rosters_title),
            onBack = onBack,
            right = {
                IconButton(onClick = {
                    scanLauncher.launch(
                        ScanOptions()
                            .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                            .setBeepEnabled(false)
                            // FT-2: portrait capture + lock; otherwise the default
                            // CaptureActivity rotates the screen to landscape
                            // (channels/groups; mirror of NewChatDialog).
                            .setCaptureActivity(PortraitCaptureActivity::class.java)
                            .setOrientationLocked(true)
                            .setPrompt(scanPrompt),
                    )
                }) {
                    Icon(
                        MinIcons.Qr,
                        contentDescription = stringResource(R.string.rosters_scan),
                        tint = MaterialTheme.colorScheme.primary,
                    )
                }
            },
        )
        // CHANNEL-S4: channels heard nearby, from a node catalog, by a link.
        MinRow(
            title = stringResource(R.string.channels_find),
            subtitle = stringResource(R.string.channels_find_hint),
            onClick = onOpenDiscovery,
        )
        RostersList(
            rosters = rosters,
            error = loadError,
            onDismissError = { loadError = null },
            onOpenRoster = onOpenRoster,
        )
    }
}

/**
 * The roster list with its error, if any, above it. TASK-190: the error used
 * to replace the list and stay until the next successful load.
 */
@Composable
internal fun RostersList(
    rosters: List<RosterInfo>,
    @StringRes error: Int?,
    onDismissError: () -> Unit,
    onOpenRoster: (rosterIdHex: String, rosterName: String) -> Unit,
) {
    Column(modifier = Modifier.fillMaxSize()) {
        error?.let { ErrorNote(it, onDismiss = onDismissError) }
        if (rosters.isEmpty()) {
            if (error == null) {
                Text(
                    text = stringResource(R.string.rosters_empty),
                    color = MaterialTheme.colorScheme.onBackground,
                    modifier = Modifier.padding(MinSpacing.s16),
                )
            }
        } else {
            LazyColumn(modifier = Modifier.fillMaxSize()) {
                items(rosters, key = { it.rosterIdHex }) { r ->
                    RosterRow(r, onClick = { onOpenRoster(r.rosterIdHex, r.name) })
                }
            }
        }
    }
}

/**
 * Parses `minroster:<hex>` → ByteArray. `null` if the prefix/hex is invalid.
 */
internal fun parseRosterUri(scanned: String): ByteArray? {
    val prefix = "minroster:"
    if (!scanned.startsWith(prefix, ignoreCase = true)) return null
    val hex = scanned.substring(prefix.length).trim()
    if (hex.length % 2 != 0 || hex.isEmpty()) return null
    val out = ByteArray(hex.length / 2)
    for (i in out.indices) {
        val hi = hexNibble(hex[i * 2]) ?: return null
        val lo = hexNibble(hex[i * 2 + 1]) ?: return null
        out[i] = ((hi shl 4) or lo).toByte()
    }
    return out
}

private fun hexNibble(c: Char): Int? = when (c) {
    in '0'..'9' -> c - '0'
    in 'a'..'f' -> c - 'a' + 10
    in 'A'..'F' -> c - 'A' + 10
    else -> null
}

@Composable
private fun RosterRow(r: RosterInfo, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(role = Role.Button, onClick = onClick)
            .background(MaterialTheme.colorScheme.surface)
            .padding(MinSpacing.s16),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.15f)),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = when (r.policy) {
                    FfiRosterPolicy.GROUP -> "G"
                },
                color = MaterialTheme.colorScheme.primary,
                style = MaterialTheme.typography.titleMedium,
            )
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = r.name,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleMedium,
            )
            Text(
                text = when (r.myRole) {
                    FfiRosterRole.OWNER -> stringResource(R.string.rosters_role_owner)
                    FfiRosterRole.ADMIN -> stringResource(R.string.rosters_role_admin)
                    FfiRosterRole.MEMBER -> stringResource(R.string.rosters_role_member)
                },
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f),
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

