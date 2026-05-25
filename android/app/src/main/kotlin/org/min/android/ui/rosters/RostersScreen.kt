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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.QrImage
import org.min.android.ui.components.ScreenHeader
import uniffi.min_ffi.FfiRosterPolicy
import uniffi.min_ffi.FfiRosterRole
import uniffi.min_ffi.RosterInfo
import uniffi.min_ffi.RosterMemberInfo

/**
 * UI-1/UI-2 (CHANNEL/GROUP roster track) — список owned+joined roster'ов,
 * создание, скан invite-QR (accept), список members.
 *
 * Все API-вызовы (NodeApi.roster_*) — sync на Dispatchers.IO; FFI-фейл
 * показывается inline. Постинг и MLS-wiring = UI-3 / G-S1.
 *
 * QR-схема: `minroster:<hex(invite_bytes)>` — owner делится через
 * RosterDetailDialog; subscriber сканирует через ScreenHeader right-action.
 */
@Composable
fun RostersScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val activeIdentity = app.activeIdentity ?: ""
    val scope = rememberCoroutineScope()

    var rosters by remember { mutableStateOf<List<RosterInfo>>(emptyList()) }
    var loadError by remember { mutableStateOf<String?>(null) }
    var showCreate by remember { mutableStateOf(false) }
    var showDetailFor by remember { mutableStateOf<RosterInfo?>(null) }
    var showInviteFor by remember { mutableStateOf<RosterInfo?>(null) }

    fun reload() {
        if (activeIdentity.isEmpty()) return
        scope.launch {
            try {
                val list = withContext(Dispatchers.IO) {
                    app.nodeApi.rosterList(activeIdentity)
                }
                rosters = list
                loadError = null
            } catch (t: Throwable) {
                loadError = t.message ?: t::class.simpleName ?: "error"
            }
        }
    }

    LaunchedEffect(activeIdentity) { reload() }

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
                            RosterRow(r, onClick = { showDetailFor = r })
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
                        // Owner только что создал — сразу показать invite-QR.
                        showInviteFor = RosterInfo(
                            rosterIdHex = created.rosterIdHex,
                            ownerIdentityHex = "",
                            name = name,
                            policy = policy,
                            myRole = FfiRosterRole.OWNER,
                            createdAtMs = 0,
                            joinedAtMs = 0,
                        )
                    } catch (t: Throwable) {
                        loadError = t.message
                        showCreate = false
                    }
                }
            },
        )
    }

    showDetailFor?.let { r ->
        RosterDetailDialog(
            roster = r,
            membersProvider = {
                withContext(Dispatchers.IO) {
                    app.nodeApi.rosterMembers(activeIdentity, r.rosterIdHex)
                }
            },
            onShowInvite = {
                showInviteFor = r
                showDetailFor = null
            },
            onDelete = {
                scope.launch {
                    try {
                        withContext(Dispatchers.IO) {
                            app.nodeApi.rosterDelete(activeIdentity, r.rosterIdHex)
                        }
                        showDetailFor = null
                        reload()
                    } catch (t: Throwable) {
                        loadError = t.message
                    }
                }
            },
            onDismiss = { showDetailFor = null },
        )
    }

    showInviteFor?.let { r ->
        InviteQrDialog(
            roster = r,
            onDismiss = { showInviteFor = null },
            inviteHexProvider = { rosterIdHex ->
                val bytes = withContext(Dispatchers.IO) {
                    app.nodeApi.rosterShare(activeIdentity, rosterIdHex)
                }
                bytes.joinToString(separator = "") { byte ->
                    "%02x".format(byte.toInt() and 0xFF)
                }
            },
        )
    }
}

/**
 * Парсить `minroster:<hex>` → ByteArray. `null` если префикс/hex невалиден.
 * Mirror [ContactUri.parse] паттерна, но для invite-blob (no name/hash).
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

@Composable
private fun RosterDetailDialog(
    roster: RosterInfo,
    membersProvider: suspend () -> List<RosterMemberInfo>,
    onShowInvite: () -> Unit,
    onDelete: () -> Unit,
    onDismiss: () -> Unit,
) {
    var members by remember(roster.rosterIdHex) { mutableStateOf<List<RosterMemberInfo>?>(null) }
    var memberError by remember(roster.rosterIdHex) { mutableStateOf<String?>(null) }
    LaunchedEffect(roster.rosterIdHex) {
        try {
            members = membersProvider()
        } catch (t: Throwable) {
            memberError = t.message
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(roster.name) },
        text = {
            Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                Text(
                    text = stringResource(R.string.rosters_members_title),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleSmall,
                )
                Spacer(modifier = Modifier.height(8.dp))
                val m = members
                if (memberError != null) {
                    Text(memberError ?: "", color = MaterialTheme.colorScheme.error)
                } else if (m == null) {
                    Text(stringResource(R.string.rosters_members_loading))
                } else if (m.isEmpty()) {
                    Text(stringResource(R.string.rosters_members_empty))
                } else {
                    m.forEach { mem ->
                        Text(
                            text = "${roleShort(mem.role)} ${mem.memberIdentityHex.take(16)}…",
                            color = MaterialTheme.colorScheme.onSurface,
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                            modifier = Modifier.padding(vertical = 2.dp),
                        )
                    }
                }
                if (roster.myRole == FfiRosterRole.OWNER) {
                    Spacer(modifier = Modifier.height(16.dp))
                    TextButton(onClick = onShowInvite) {
                        Text(stringResource(R.string.rosters_share_invite))
                    }
                    TextButton(onClick = onDelete) {
                        Text(
                            stringResource(R.string.rosters_delete),
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.close))
            }
        },
    )
}

@Composable
private fun roleShort(role: FfiRosterRole): String = stringResource(
    when (role) {
        FfiRosterRole.OWNER -> R.string.rosters_role_owner_short
        FfiRosterRole.ADMIN -> R.string.rosters_role_admin_short
        FfiRosterRole.MEMBER -> R.string.rosters_role_member_short
    },
)

@Composable
private fun InviteQrDialog(
    roster: RosterInfo,
    onDismiss: () -> Unit,
    inviteHexProvider: suspend (String) -> String,
) {
    var inviteHex by remember(roster.rosterIdHex) { mutableStateOf<String?>(null) }
    LaunchedEffect(roster.rosterIdHex) {
        try {
            inviteHex = inviteHexProvider(roster.rosterIdHex)
        } catch (t: Throwable) {
            inviteHex = ""
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(roster.name) },
        text = {
            val hex = inviteHex
            if (hex == null) {
                Text(stringResource(R.string.rosters_invite_loading))
            } else if (hex.isEmpty()) {
                Text(stringResource(R.string.rosters_invite_error))
            } else {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    QrImage(
                        content = "minroster:$hex",
                        sizePx = 640,
                        modifier = Modifier.size(280.dp).background(Color.White),
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = stringResource(R.string.rosters_invite_hint),
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.close))
            }
        },
    )
}
