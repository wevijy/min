// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.groups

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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.GroupRole
import org.min.android.R
import org.min.android.service.GroupSummary
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.FabClearance
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.ErrorNote
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.ScreenHeader

/**
 * GROUP-FS F11-S3: главный экран MLS-групп. List + FAB. Detail (chat-view) —
 * F11-S5; create-dialog — F11-S4 (раскрывается через [onCreate]).
 */
@Composable
fun GroupsScreen(
    nodeVm: NodeViewModel,
    onBack: () -> Unit,
    onOpenGroup: (groupIdHex: String, name: String) -> Unit,
) {
    val state by nodeVm.state.collectAsState()
    val groups = state.groups
    var showCreate by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(
            title = stringResource(R.string.groups_title),
            onBack = onBack,
        )
        state.groupCreateError?.let { ErrorNote(it, onDismiss = nodeVm::clearGroupCreateError) }
        Box(modifier = Modifier.fillMaxSize()) {
            if (groups.isEmpty()) {
                Text(
                    text = stringResource(R.string.groups_empty),
                    color = MaterialTheme.colorScheme.onBackground,
                    modifier = Modifier.padding(16.dp),
                )
            } else {
                LazyColumn(modifier = Modifier.fillMaxSize(), contentPadding = FabClearance) {
                    items(groups, key = { it.groupIdHex }) { g ->
                        GroupRow(g, onClick = { onOpenGroup(g.groupIdHex, g.name) })
                    }
                }
            }
            FloatingActionButton(
                onClick = { showCreate = true },
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(20.dp),
            ) {
                Icon(
                    Icons.Default.Add,
                    contentDescription = stringResource(R.string.groups_create),
                )
            }
        }
    }

    if (showCreate) {
        // F11-S4: контакты из state.chats (известные нам peer-hash'и с
        // именами). Используем uniq-by-hex (превью могут дублироваться).
        val contacts = state.chats
            .distinctBy { it.peerHashHex }
            .map { it.peerHashHex to it.name.ifBlank { it.peerHashHex.take(8) } }
        CreateGroupDialog(
            contacts = contacts,
            onDismiss = { showCreate = false },
            onCreate = { name, selectedHashes ->
                nodeVm.createGroup(name, selectedHashes)
                showCreate = false
            },
        )
    }
}

@Composable
private fun CreateGroupDialog(
    contacts: List<Pair<String, String>>, // (hashHex, displayName)
    onDismiss: () -> Unit,
    onCreate: (name: String, selectedHashes: List<String>) -> Unit,
) {
    var name by remember { mutableStateOf("") }
    val selected = remember { mutableStateOf(setOf<String>()) }

    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.groups_create_title)) },
        text = {
            Column {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it.take(64) },
                    label = { Text(stringResource(R.string.groups_name_label)) },
                    singleLine = true,
                )
                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    stringResource(R.string.groups_members_label),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.labelLarge,
                )
                if (contacts.isEmpty()) {
                    Text(
                        stringResource(R.string.groups_members_empty),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(top = 8.dp),
                    )
                } else {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 240.dp),
                    ) {
                        items(contacts, key = { it.first }) { (hash, displayName) ->
                            val isOn = hash in selected.value
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        selected.value = if (isOn) {
                                            selected.value - hash
                                        } else {
                                            selected.value + hash
                                        }
                                    }
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(checked = isOn, onCheckedChange = null)
                                Spacer(modifier = Modifier.height(0.dp))
                                Text(
                                    text = displayName,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier
                                        .padding(start = 8.dp)
                                        .fillMaxWidth(),
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                onClick = { onCreate(name.trim(), selected.value.toList()) },
                enabled = name.trim().isNotEmpty(),
            ) {
                Text(stringResource(R.string.groups_create_confirm))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(R.string.groups_cancel))
            }
        },
    )
}

@Composable
private fun GroupRow(g: GroupSummary, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .clickable(onClick = onClick)
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                g.name,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleMedium,
            )
            val roleLabel = when (g.role) {
                GroupRole.Owner -> stringResource(R.string.groups_role_owner)
                GroupRole.Admin -> stringResource(R.string.groups_role_admin)
                GroupRole.Member -> stringResource(R.string.groups_role_member)
            }
            Text(
                pluralStringResource(R.plurals.groups_row_sub, g.memberCount, g.memberCount, roleLabel),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
