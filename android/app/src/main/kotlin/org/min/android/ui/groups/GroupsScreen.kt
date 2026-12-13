// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.groups

import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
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
import org.min.android.R
import org.min.android.service.GroupSummary
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.FabClearance
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.ErrorNote
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.takeWithoutSplitting

/**
 * GROUP-FS F11-S3: main screen of MLS groups. List + FAB. Detail (chat view) —
 * F11-S5; create dialog — F11-S4 (opened via [onCreate]).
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
        OpenCreatedGroup(state.createdGroup, onOpen = onOpenGroup, onConsumed = nodeVm::consumeCreatedGroup)
        Box(modifier = Modifier.fillMaxSize()) {
            if (groups.isEmpty()) {
                Text(
                    text = stringResource(R.string.groups_empty),
                    color = MaterialTheme.colorScheme.onBackground,
                    modifier = Modifier.padding(MinSpacing.s16),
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
                    .padding(MinSpacing.s20),
            ) {
                Icon(
                    MinIcons.Plus,
                    contentDescription = stringResource(R.string.groups_create),
                )
            }
        }
    }

    if (showCreate) {
        // F11-S4: contacts from state.chats (peer hashes we know, with
        // names). We use unique-by-hex (previews may duplicate).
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

/**
 * TASK-565: a group created here opens as soon as the node reports it, so
 * "Create" lands in the new group instead of back on the list.
 */
@Composable
internal fun OpenCreatedGroup(created: Pair<String, String>?, onOpen: (String, String) -> Unit, onConsumed: () -> Unit) {
    LaunchedEffect(created) {
        val (gid, name) = created ?: return@LaunchedEffect
        onConsumed()
        onOpen(gid, name)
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
    var tried by remember { mutableStateOf(false) }
    val nameMissing = tried && name.isBlank()

    MinDialog(
        onDismissRequest = onDismiss,
        // TASK-558: a stray tap does not throw away a name or a choice.
        discardGuard = name.isNotEmpty() || selected.value.isNotEmpty(),
        title = { Text(stringResource(R.string.groups_create_title)) },
        text = {
            Column {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it.takeWithoutSplitting(64) },
                    label = { Text(stringResource(R.string.groups_name_label)) },
                    singleLine = true,
                    isError = nameMissing,
                    supportingText = if (nameMissing) {
                        { Text(stringResource(R.string.form_name_required)) }
                    } else {
                        null
                    },
                )
                Spacer(modifier = Modifier.height(MinSpacing.s12))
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
                        modifier = Modifier.padding(top = MinSpacing.s8),
                    )
                } else {
                    MemberCheckList(
                        people = contacts,
                        selected = selected.value,
                        onToggle = { selected.value = selected.value.toggled(it) },
                        maxHeight = 240.dp,
                    )
                }
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                onClick = {
                    tried = true
                    if (name.isNotBlank()) onCreate(name.trim(), selected.value.toList())
                },
            ) {
                Text(stringResource(R.string.groups_create_confirm))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) {
                Text(stringResource(R.string.cancel))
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
            .clickable(role = Role.Button, onClick = onClick)
            .padding(MinSpacing.s16),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                g.name,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleMedium,
            )
            Text(
                pluralStringResource(R.plurals.groups_row_sub, g.memberCount, g.memberCount, roleLabel(g.role)),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
