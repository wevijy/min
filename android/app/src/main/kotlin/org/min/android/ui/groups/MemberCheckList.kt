// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.groups

import androidx.compose.foundation.layout.Row
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * A scrollable list of people, each a row with a checkbox; a tap anywhere on
 * the row toggles it and is announced as a checkbox with its state.
 * [people] are `hash to display name`. TASK-213: the
 * create-group, add-members and remove-members dialogs each carried their
 * own copy of this list.
 */
@Composable
internal fun MemberCheckList(
    people: List<Pair<String, String>>,
    selected: Set<String>,
    onToggle: (hash: String) -> Unit,
    maxHeight: Dp,
) {
    LazyColumn(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(max = maxHeight),
    ) {
        items(people, key = { it.first }) { (hash, displayName) ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    // One toggle for the whole row, with its state: the
                    // checkbox itself is decorative (onCheckedChange = null),
                    // so without this TalkBack read no checked state at all.
                    .toggleable(
                        value = hash in selected,
                        role = Role.Checkbox,
                        onValueChange = { onToggle(hash) },
                    )
                    // TASK-719 (design audit #32): a 48 dp row, not the checkbox's 20 plus 8.
                    .heightIn(min = MinDimens.touchTarget)
                    .padding(vertical = MinSpacing.s4),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Checkbox(checked = hash in selected, onCheckedChange = null)
                Text(
                    text = displayName,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier
                        .padding(start = MinSpacing.s8)
                        .fillMaxWidth(),
                )
            }
        }
    }
}

/** [selected] with [hash] flipped in or out. */
internal fun Set<String>.toggled(hash: String): Set<String> =
    if (hash in this) this - hash else this + hash
