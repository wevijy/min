// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors

/*
 * TASK-676 (design page `target/design-review/chats-v1`, agreed 2026-12-09):
 * the parts the chat list and the Contacts tab share — one filled search
 * field for both (П1: they were two different fields side by side), the
 * empty state with its one action, and the caption over a list section.
 */

/** Size of the glyph in the round field of an [EmptyState]. */
private val EmptyGlyph = 32.dp

/** The round field behind it. */
private val EmptyField = 72.dp

/**
 * The filled search field: a magnifier, [placeholder] while empty, one line.
 * The field is spoken by [placeholder]; [modifier] carries a focus requester
 * when the field should take the keyboard on opening.
 */
@Composable
fun MinSearchField(
    query: String,
    onQuery: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
    fieldModifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .clip(MinShapes.card)
            .background(MaterialTheme.colorScheme.surface)
            .border(1.dp, MaterialTheme.minColors.border, MinShapes.card)
            .padding(horizontal = MinSpacing.s16),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Icon(MinIcons.Search, contentDescription = null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(18.dp))
        Box(modifier = Modifier.weight(1f)) {
            if (query.isEmpty()) {
                Text(placeholder, color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.bodyLarge, maxLines = 1)
            }
            BasicTextField(
                value = query,
                onValueChange = onQuery,
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(color = MaterialTheme.colorScheme.onSurface),
                cursorBrush = SolidColor(MaterialTheme.minColors.accent),
                modifier = fieldModifier.fillMaxWidth().semantics { contentDescription = placeholder },
            )
        }
    }
}

/**
 * An empty list: a glyph in a round field, one title, one line, and the one
 * action that fills the list ([action] on [onAction]) — not a sentence that
 * names a button somewhere else (П6). [extra] sits between the line and
 * the action (TASK-690: the empty Chats' "someone nearby / nobody").
 */
@Composable
fun EmptyState(
    icon: ImageVector,
    title: String,
    body: String,
    action: String,
    onAction: () -> Unit,
    modifier: Modifier = Modifier,
    extra: (@Composable () -> Unit)? = null,
) {
    Column(
        modifier = modifier.fillMaxWidth().padding(horizontal = MinSpacing.s32, vertical = MinSpacing.s24),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier.size(EmptyField).clip(CircleShape).background(MaterialTheme.minColors.surface2),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(EmptyGlyph))
        }
        Text(
            title,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.titleLarge,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = MinSpacing.s16).semantics { heading() },
        )
        Text(
            body,
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = MinSpacing.s8),
        )
        extra?.invoke()
        TonalButton(action, onAction, icon = MinIcons.PersonAdd, modifier = Modifier.padding(top = MinSpacing.s16))
    }
}

/** The caption over a section of a list: upper case, [count] at its end. */
@Composable
fun ListSectionLabel(text: String, count: Int? = null, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(start = MinSpacing.s20, end = MinSpacing.s20, top = MinSpacing.s20, bottom = MinSpacing.s4)
            .semantics(mergeDescendants = true) { heading() },
    ) {
        Text(
            text.uppercase(),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.weight(1f),
        )
        if (count != null) {
            Text(count.toString(), color = MaterialTheme.minColors.text3, style = MaterialTheme.typography.labelMedium)
        }
    }
}

@MinPreviews
@Composable
private fun ListKitPreview() {
    MinPreviewSurface {
        Column(modifier = Modifier.padding(vertical = MinSpacing.s12)) {
            MinSearchField(query = "", onQuery = {}, placeholder = "Search by name", modifier = Modifier.padding(horizontal = MinSpacing.s16))
            ListSectionLabel("Nearby", count = 2)
            EmptyState(MinIcons.Chat, "Your chats will be here", "Add your first contact: show your card or scan a friend's.", "Add contact", {})
        }
    }
}
