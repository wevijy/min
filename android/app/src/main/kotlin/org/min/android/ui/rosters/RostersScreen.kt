package org.min.android.ui.rosters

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
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.components.QrImage
import org.min.android.ui.components.ScreenHeader
import uniffi.min_ffi.FfiRosterPolicy
import uniffi.min_ffi.FfiRosterRole
import uniffi.min_ffi.RosterCreatedInfo
import uniffi.min_ffi.RosterInfo

/**
 * UI-1 (CHANNEL/GROUP roster track) — список owned+joined roster'ов
 * текущей identity, кнопка «+» для создания, тап → диалог с invite-QR.
 *
 * Все API-вызовы (NodeApi.roster_*) — sync на dispatcher.IO; FFI-фейл =
 * inline-error в state. Постинг и member-mgmt UI = UI-2/UI-3.
 *
 * QR-контент: `minroster:<hex(invite_bytes)>` — receiver сканирует тем
 * же URI-pattern что [ContactUri] (UX-C). Decode = strip префикса +
 * `hex.decode` → [RostersScanScreen] (UI-2) → `roster_accept`.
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

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.rosters_title), onBack = onBack)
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
                            RosterRow(r, onClick = { showInviteFor = r })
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
                        // Сразу показать invite QR — owner закрывает диалог
                        // и тут же делится ссылкой.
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
