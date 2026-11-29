// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.blocked

import androidx.activity.ComponentActivity
import org.min.android.ui.theme.MinSpacing
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.FOREIGN_NAME_MAX_LINES
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader

/**
 * MSGR-BLOCK-unblock-ui: list of blocked contacts with an "Unblock" button.
 * The source of truth is `NodeUiState.blocked`. The name is shown via
 * `ContactActions.shownName(hash)` (the saved alias, else the card or
 * announce name, TASK-631), or else the first 8 characters of the hash.
 */
@Composable
fun BlockedContactsScreen(onBack: () -> Unit) {
    val activity = LocalActivity.current as ComponentActivity
    val nodeVm: NodeViewModel = viewModel(viewModelStoreOwner = activity)
    val ui by nodeVm.state.collectAsState()
    val blocked = ui.blocked.toList().sorted()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.blocked_title), onBack = onBack)
        if (blocked.isEmpty()) {
            Box(
                modifier = Modifier.fillMaxSize().padding(MinSpacing.s24),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = stringResource(R.string.blocked_empty),
                    color = MaterialTheme.colorScheme.onBackground,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .background(MaterialTheme.colorScheme.surface),
            ) {
                items(blocked, key = { it }) { hash ->
                    val name = nodeVm.contacts.shownName(hash) ?: hash.take(8)
                    MinRow(
                        title = name,
                        titleMaxLines = FOREIGN_NAME_MAX_LINES,
                        subtitle = hash.take(16),
                        subtitleMaxLines = 1,
                        right = {
                            TextButton(onClick = { nodeVm.contacts.setContactBlocked(hash, false) }) {
                                Text(stringResource(R.string.blocked_unblock))
                            }
                        },
                    )
                }
            }
        }
    }
}
