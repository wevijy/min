// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.annotation.StringRes
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import org.min.android.R

/**
 * An error shown above the content it concerns rather than in its place,
 * until the reader closes it. TalkBack announces it when it appears.
 *
 * TASK-190: roster screens replaced the whole list with the error text and
 * kept it there until the next successful load.
 */
@Composable
fun ErrorNote(@StringRes text: Int, onDismiss: () -> Unit, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier.fillMaxWidth().padding(start = MinSpacing.s16, end = MinSpacing.s4),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = stringResource(text),
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier
                .weight(1f)
                .semantics { liveRegion = LiveRegionMode.Polite },
        )
        TextButton(onClick = onDismiss) { Text(stringResource(R.string.close)) }
    }
}

/**
 * TASK-719 (design audit #17): why a field or a form cannot go on, under it.
 * One look for all of them — the error colour (warn is the accent in the
 * dark theme, a warning, not a refusal) — and read out when it appears.
 * A blank [text] keeps the line's height for an error to come.
 */
@Composable
fun FieldError(text: String, modifier: Modifier = Modifier) {
    Text(
        text = text,
        color = MaterialTheme.colorScheme.error,
        style = MaterialTheme.typography.bodySmall,
        modifier = modifier.semantics { liveRegion = LiveRegionMode.Polite },
    )
}
