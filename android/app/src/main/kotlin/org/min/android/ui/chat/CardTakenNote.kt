// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.minColors

/**
 * TASK-595: why the header reads "Needs a new link". The peer's node said
 * that somebody else used the one-shot link this device added it by, so
 * nothing sent here arrives; the header has room for the verdict only, and
 * this says what happened and what to do. A new link from the same person
 * replaces the dead one and the chat goes on. Quiet colour: it is not an
 * error of this device and nothing here is broken.
 */
@Composable
internal fun CardTakenNote(peerName: String) {
    Text(
        text = stringResource(R.string.chat_card_taken_note, peerName),
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier
            .chatTag(ChatElement.CARD_TAKEN)
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8)
            .semantics { liveRegion = LiveRegionMode.Polite },
    )
}

@MinPreviews
@Composable
private fun CardTakenNotePreview() {
    MinPreviewSurface { CardTakenNote("Екатерина Константинопольская") }
}
