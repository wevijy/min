package org.min.android.ui.groups

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.GroupRole
import org.min.android.R
import org.min.android.service.GroupSummary
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.ScreenHeader

/**
 * GROUP-FS F11-S3: главный экран MLS-групп. List + FAB. Detail (chat-view) —
 * F11-S5; create-dialog — F11-S4 (раскрывается через [onCreate]).
 */
@Composable
fun GroupsScreen(
    nodeVm: NodeViewModel,
    onBack: () -> Unit,
    onCreate: () -> Unit,
    onOpenGroup: (groupIdHex: String, name: String) -> Unit,
) {
    val state by nodeVm.state.collectAsState()
    val groups = state.groups

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(
            title = stringResource(R.string.groups_title),
            onBack = onBack,
        )
        Box(modifier = Modifier.fillMaxSize()) {
            if (groups.isEmpty()) {
                Text(
                    text = stringResource(R.string.groups_empty),
                    color = MaterialTheme.colorScheme.onBackground,
                    modifier = Modifier.padding(16.dp),
                )
            } else {
                LazyColumn(modifier = Modifier.fillMaxSize()) {
                    items(groups, key = { it.groupIdHex }) { g ->
                        GroupRow(g, onClick = { onOpenGroup(g.groupIdHex, g.name) })
                    }
                }
            }
            FloatingActionButton(
                onClick = onCreate,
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
                stringResource(R.string.groups_row_sub, g.memberCount, roleLabel),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
