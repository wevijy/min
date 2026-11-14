// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import android.content.ClipboardManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.qr.IntroQr
import org.min.android.security.SensitiveClipboard
import org.min.android.ui.components.AnimatedQr
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.copyPulse
import org.min.android.ui.components.rememberCopyFeedback
import org.min.android.ui.identity.IdentityUi
import org.min.android.ui.nfc.NfcNotice
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.QrPaper
import org.min.android.ui.theme.minColors

/**
 * TASK-396 (artboard `Card`): my card as a loop of QR frames, my name and
 * short address, and the two other carriers. "Link" copies the card link and
 * confirms it on the button itself (TASK-391: Android 13+ shows its own
 * clipboard overlay, a toast on top would be a second one).
 */
@Composable
internal fun CardShowPane(
    frames: List<String>?,
    me: IdentityUi.Ready?,
    notice: NfcNotice?,
    onTap: () -> Unit,
    onLink: () -> Unit,
) {
    var shown by remember(frames) { mutableIntStateOf(0) }
    Box(
        modifier = Modifier
            .widthIn(max = CARD_BOX)
            .fillMaxWidth()
            .aspectRatio(1f)
            .clip(MinShapes.qrCard)
            .background(QrPaper)
            .padding(14.dp),
    ) {
        if (frames != null) {
            AnimatedQr(frames = frames, modifier = Modifier.fillMaxSize(), onShown = { shown = it })
        }
    }
    if (frames != null && frames.size > 1) {
        FrameDots(
            total = frames.size,
            filled = shown,
            current = shown,
            description = stringResource(R.string.card_frames_cd, shown + 1, frames.size),
        )
    }
    if (me != null) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                me.name,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.headlineSmall,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                textAlign = TextAlign.Center,
            )
            Text(
                me.hashGrouped.split(" ").take(3).joinToString(" "),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                modifier = Modifier.padding(top = 4.dp),
            )
        }
    }
    Text(
        stringResource(R.string.card_show_hint),
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.bodyMedium,
        textAlign = TextAlign.Center,
        modifier = Modifier.widthIn(max = CARD_TEXT),
    )
    (notice as? NfcNotice.ExportFailed)?.let {
        Text(
            stringResource(R.string.nfc_err_export),
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodyMedium,
            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
        )
    }
    val clipboard = LocalContext.current.getSystemService(ClipboardManager::class.java)
    val feedback = rememberCopyFeedback()
    // Keyed by the notice, not the text: a second tap builds an equal link
    // and must be confirmed again.
    val ready = notice as? NfcNotice.LinkReady
    LaunchedEffect(ready) {
        if (ready != null) {
            // TASK-595: the link carries the secret of the first contact, so
            // the clip is marked sensitive (no preview, no keyboard history).
            // It is not cleared on a timer: the link is copied to be pasted
            // into another app, at the user's pace.
            clipboard.setPrimaryClip(SensitiveClipboard.clip(ready.link))
            feedback.copied()
        }
    }
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        CardButton(MinIcons.Tap, stringResource(R.string.card_tap), onTap, Modifier.weight(1f))
        CardButton(
            MinIcons.Link,
            if (feedback.shown) stringResource(R.string.card_link_copied) else stringResource(R.string.card_link),
            onLink,
            Modifier.weight(1f).copyPulse(feedback).semantics { liveRegion = LiveRegionMode.Polite },
        )
    }
}

/** A 48 dp secondary button of the card sheet (artboard `Card`). */
@Composable
internal fun CardButton(icon: ImageVector?, label: String, onClick: () -> Unit, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier
            .heightIn(min = 48.dp)
            .clip(MinShapes.button)
            .background(MaterialTheme.minColors.surface2)
            .border(BorderStroke(1.dp, MaterialTheme.minColors.border), MinShapes.button)
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, tint = MaterialTheme.minColors.accent, modifier = Modifier.size(20.dp))
        }
        Text(
            label,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.labelLarge,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            textAlign = TextAlign.Center,
        )
    }
}

@MinPreviews
@Composable
private fun CardShowPanePreview() {
    MinPreviewSurface {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
            CardShowPane(
                frames = IntroQr.frames(ByteArray(7154) { (it * 31).toByte() }),
                me = IdentityUi.Ready("Саша", "a3f9 1c27 8e40 5b6c 7d8e 9f00 1122 3344"),
                notice = null,
                onTap = {},
                onLink = {},
            )
        }
    }
}
