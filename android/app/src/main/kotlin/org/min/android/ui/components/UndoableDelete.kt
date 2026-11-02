// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/**
 * TASK-564: a delete with Undo instead of a confirmation (`ux-ui` copy.md:
 * undo beats asking). The item is hidden at once and deleted for real only
 * when the snackbar goes without Undo — timed out, swiped away, replaced by
 * the next delete, or the screen left (its scope cancelled).
 */
@Stable
class UndoableDelete internal constructor(
    private val host: SnackbarHostState,
    private val scope: CoroutineScope,
    private val message: () -> String,
    private val action: () -> String,
    private val commit: () -> (String) -> Unit,
) {
    /** Ids hidden while their delete waits or after it went through. */
    var hidden by mutableStateOf(emptySet<String>())
        private set

    /** Hide [id] and offer Undo; delete it when the offer goes unused. */
    fun delete(id: String) {
        // One offer at a time: the one on screen goes through now.
        host.currentSnackbarData?.dismiss()
        hidden = hidden + id
        scope.launch {
            var undone = false
            try {
                undone = host.showSnackbar(message(), action(), duration = SnackbarDuration.Long) ==
                    SnackbarResult.ActionPerformed
            } finally {
                // Kept hidden after the commit: the list drops the item when
                // the store does, and showing it in between would flicker.
                if (undone) hidden = hidden - id else commit()(id)
            }
        }
    }
}

/** An [UndoableDelete] showing its offer in [host]; [commit] deletes for real. */
@Composable
fun rememberUndoableDelete(
    host: SnackbarHostState,
    message: String,
    action: String,
    commit: (String) -> Unit,
): UndoableDelete {
    val scope = rememberCoroutineScope()
    val currentMessage by rememberUpdatedState(message)
    val currentAction by rememberUpdatedState(action)
    val currentCommit by rememberUpdatedState(commit)
    return remember(host, scope) {
        UndoableDelete(host, scope, { currentMessage }, { currentAction }, { currentCommit })
    }
}
