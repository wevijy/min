// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.blocked

import androidx.activity.ComponentActivity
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader

/**
 * MSGR-BLOCK-unblock-ui: список заблокированных контактов с кнопкой
 * «Разблокировать». Источник правды — `NodeUiState.blocked`. Имя
 * показывается через `NodeViewModel.contactName(hash)` (сохранённый
 * alias), либо первые 8 символов хеша как fallback.
 */
@Composable
fun BlockedContactsScreen(onBack: () -> Unit) {
    val activity = LocalContext.current as ComponentActivity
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
                modifier = Modifier.fillMaxSize().padding(24.dp),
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
                    val name = nodeVm.contactName(hash) ?: hash.take(8)
                    MinRow(
                        title = name,
                        subtitle = hash.take(16),
                        right = {
                            TextButton(onClick = { nodeVm.setContactBlocked(hash, false) }) {
                                Text(stringResource(R.string.blocked_unblock))
                            }
                        },
                    )
                }
            }
        }
    }
}
