package org.min.android.ui.rosters

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import uniffi.min_ffi.FfiRosterPolicy
import uniffi.min_ffi.FfiRosterRole
import uniffi.min_ffi.RosterInfo

/**
 * UI-1/UI-2 (CHANNEL/GROUP roster track) — список owned+joined roster'ов
 * + создание + скан invite-QR (accept). Тап по строке → [RosterViewScreen]
 * (UI-3, feed + composer); members/invite/delete доступны там через
 * 3-dot menu в header.
 *
 * UX-bug-1: подписан на [NodeUiState.rostersChangedTick] — при incoming
 * roster-membership-change событиях (`RosterMemberLeft` /
 * `RosterMemberRemoved` / `RosterRemovedSelf`) экран перечитывает список,
 * иначе запись могла «пропасть» из UI без перезахода в Settings.
 */
@Composable
fun RostersScreen(
    nodeVm: NodeViewModel,
    onBack: () -> Unit,
    onOpenRoster: (rosterIdHex: String, rosterName: String) -> Unit,
    nodeVm: NodeViewModel? = null,
) {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val activeIdentity = app.activeIdentity ?: ""
    val scope = rememberCoroutineScope()
    val state by nodeVm.state.collectAsState()

    var rosters by remember { mutableStateOf<List<RosterInfo>>(emptyList()) }
    var loadError by remember { mutableStateOf<String?>(null) }
    var showCreate by remember { mutableStateOf(false) }

    fun reload() {
        if (activeIdentity.isEmpty()) return
        scope.launch {
            try {
                val list = withContext(Dispatchers.IO) {
                    app.nodeApi.rosterList(activeIdentity)
                }
                rosters = list
                loadError = null
                // UX-unified: держим NodeUiState.rosters в синке после
                // create/accept — иначе главный feed увидит изменение
                // только после следующего roster-membership event'а.
                nodeVm?.refreshRosters()
            } catch (t: Throwable) {
                loadError = t.message ?: t::class.simpleName ?: "error"
            }
        }
    }

    LaunchedEffect(activeIdentity, state.rostersChangedTick) { reload() }

    val scanPrompt = stringResource(R.string.rosters_scan_prompt)
    val scanError = stringResource(R.string.rosters_scan_invalid)
    val scanLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val scanned = result.contents ?: return@rememberLauncherForActivityResult
        val bytes = parseRosterUri(scanned)
        if (bytes == null) {
            loadError = scanError
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    app.nodeApi.rosterAccept(activeIdentity, bytes)
                }
                reload()
            } catch (t: Throwable) {
                loadError = t.message ?: "accept failed"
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
                            .setOrientationLocked(false)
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
        Box(modifier = Modifier.fillMaxSize()) {
            when {
                loadError != null -> {
                    Text(
                        text = loadError ?: "",
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.padding(16.dp),
                    )
                }
                rosters.isEmpty() -> {
                    Text(
                        text = stringResource(R.string.rosters_empty),
                        color = MaterialTheme.colorScheme.onBackground,
                        modifier = Modifier.padding(16.dp),
                    )
                }
                else -> {
                    LazyColumn(modifier = Modifier.fillMaxSize()) {
                        items(rosters, key = { it.rosterIdHex }) { r ->
                            RosterRow(r, onClick = { onOpenRoster(r.rosterIdHex, r.name) })
                        }
                    }
                }
            }
            FloatingActionButton(
                onClick = { showCreate = true },
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(20.dp),
            ) {
                Icon(Icons.Default.Add, contentDescription = stringResource(R.string.rosters_create))
            }
        }
    }

    if (showCreate) {
        CreateRosterDialog(
            onDismiss = { showCreate = false },
            onCreate = { name, policy ->
                scope.launch {
                    try {
                        val created = withContext(Dispatchers.IO) {
                            app.nodeApi.rosterCreate(activeIdentity, name, policy)
                        }
                        showCreate = false
                        reload()
                        // Сразу открыть view — owner может через menu → Show
                        // invite поделиться. Прыжок в view = ожидаемый UX
                        // (создал → видишь свой канал).
                        onOpenRoster(created.rosterIdHex, name)
                    } catch (t: Throwable) {
                        loadError = t.message
                        showCreate = false
                    }
                }
            },
        )
    }
}

/**
 * Парсить `minroster:<hex>` → ByteArray. `null` если префикс/hex невалиден.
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
            .clickable(onClick = onClick)
            .background(MaterialTheme.colorScheme.surface)
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(20.dp))
                .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.15f)),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = when (r.policy) {
                    FfiRosterPolicy.CHANNEL -> "#"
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

@Composable
private fun CreateRosterDialog(
    onDismiss: () -> Unit,
    onCreate: (String, FfiRosterPolicy) -> Unit,
) {
    var name by remember { mutableStateOf("") }
    var policy by remember { mutableStateOf(FfiRosterPolicy.CHANNEL) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.rosters_create_title)) },
        text = {
            Column {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it.take(64) },
                    label = { Text(stringResource(R.string.rosters_name_label)) },
                    singleLine = true,
                )
                Spacer(modifier = Modifier.height(8.dp))
                PolicyRadio(
                    selected = policy == FfiRosterPolicy.CHANNEL,
                    onSelect = { policy = FfiRosterPolicy.CHANNEL },
                    label = stringResource(R.string.rosters_policy_channel),
                )
                PolicyRadio(
                    selected = policy == FfiRosterPolicy.GROUP,
                    onSelect = { policy = FfiRosterPolicy.GROUP },
                    label = stringResource(R.string.rosters_policy_group),
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onCreate(name.trim(), policy) },
                enabled = name.trim().isNotEmpty(),
            ) {
                Text(stringResource(R.string.rosters_create))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.rosters_cancel))
            }
        },
    )
}

@Composable
private fun PolicyRadio(selected: Boolean, onSelect: () -> Unit, label: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .selectable(selected = selected, onClick = onSelect),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = onSelect)
        Text(label, color = MaterialTheme.colorScheme.onSurface)
    }
}
