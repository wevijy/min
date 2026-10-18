// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import org.min.android.R
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.MinIcons
import org.min.android.ui.nearby.shortId
import org.min.android.ui.nfc.CardScan
import org.min.android.ui.nfc.CardSource
import org.min.android.ui.nfc.NfcNotice
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.ViewfinderGround
import org.min.android.ui.theme.minColors

/**
 * TASK-396 (artboard `Scan`): film a friend's card. The camera runs inside
 * the viewfinder; frames are collected in any order; once the card is whole
 * and imported, the viewfinder turns into a check and the contact card with
 * "Message" / "Another one" appears.
 */
@Composable
internal fun CardScanPane(
    scan: CardScan?,
    notice: NfcNotice?,
    onFrame: (String) -> Unit,
    onWrite: (hash: String, name: String) -> Unit,
    onAnother: () -> Unit,
) {
    val added = notice as? NfcNotice.Added
    val failed = notice != null && added == null
    Viewfinder(running = added == null && !failed, done = added != null, onFrame = onFrame)
    if (scan != null && scan.total > 1) {
        FrameDots(
            total = scan.total,
            filled = scan.received,
            current = null,
            description = stringResource(R.string.intro_qr_progress, scan.received, scan.total),
        )
    }
    when {
        added != null -> AddedCard(added, onWrite, onAnother)
        failed -> {
            ScanFailure(notice)
            CardButton(null, stringResource(R.string.card_scan_another), onAnother, Modifier.fillMaxWidth())
        }
        else -> ScanProgress(scan)
    }
}

@Composable
private fun ScanProgress(scan: CardScan?) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier.widthIn(max = CARD_BOX).semantics { liveRegion = LiveRegionMode.Polite },
    ) {
        val title = when {
            scan == null -> null
            scan.corrupt -> stringResource(R.string.intro_qr_corrupt)
            scan.complete -> stringResource(R.string.card_scan_checking)
            else -> stringResource(R.string.intro_qr_progress, scan.received, scan.total)
        }
        if (title != null) {
            Text(
                title,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.headlineSmall,
                textAlign = TextAlign.Center,
            )
        }
        Text(
            stringResource(R.string.card_scan_hint),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = 10.dp),
        )
    }
}

@Composable
private fun ScanFailure(notice: NfcNotice) {
    val text = when (notice) {
        is NfcNotice.Expired -> stringResource(R.string.nfc_err_expired)
        is NfcNotice.ImportFailed -> stringResource(R.string.nfc_err_import)
        is NfcNotice.ExportFailed -> stringResource(R.string.nfc_err_export)
        else -> stringResource(R.string.nfc_err_rejected)
    }
    Text(
        text,
        color = MaterialTheme.colorScheme.error,
        style = MaterialTheme.typography.bodyMedium,
        textAlign = TextAlign.Center,
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
    )
}

@Composable
private fun AddedCard(added: NfcNotice.Added, onWrite: (String, String) -> Unit, onAnother: () -> Unit) {
    val name = added.name.ifBlank { added.hashHex.take(8) }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(MinShapes.transportCard)
            .background(MaterialTheme.minColors.surface2)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Avatar(name = name, size = 48.dp)
        Column(modifier = Modifier.weight(1f)) {
            Text(
                name,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                stringResource(R.string.card_scan_in_contacts, shortId(added.hashHex)),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            modifier = Modifier
                .weight(1f)
                .heightIn(min = 48.dp)
                .clip(MinShapes.button)
                .background(MaterialTheme.minColors.accent)
                .clickable(role = Role.Button) { onWrite(added.hashHex, name) }
                .padding(horizontal = 12.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(MinIcons.Chat, contentDescription = null, tint = MaterialTheme.colorScheme.onPrimary, modifier = Modifier.size(20.dp))
            Text(
                stringResource(R.string.btn_write),
                color = MaterialTheme.colorScheme.onPrimary,
                style = MaterialTheme.typography.labelLarge,
                maxLines = 1,
            )
        }
        CardButton(null, stringResource(R.string.card_scan_another), onAnother, Modifier.weight(1f))
    }
}

/**
 * The 300 dp viewfinder with accent corner brackets. [running] keeps the
 * camera on; [done] replaces the picture with the check. Without the camera
 * permission it asks for it in place.
 */
@Composable
private fun Viewfinder(running: Boolean, done: Boolean, onFrame: (String) -> Unit) {
    val context = LocalContext.current
    var granted by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED,
        )
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted = it }
    val accent = MaterialTheme.minColors.accent
    val label = stringResource(R.string.card_scan_viewfinder_cd)
    Box(
        modifier = Modifier
            .widthIn(max = CARD_BOX)
            .fillMaxWidth()
            .aspectRatio(1f)
            .clip(MinShapes.qrCard)
            .background(ViewfinderGround)
            .semantics { contentDescription = label }
            .drawWithContent {
                drawContent()
                val w = 4.dp.toPx()
                val len = 34.dp.toPx()
                val inset = 18.dp.toPx()
                val (l, t, r, b) = listOf(inset, inset, size.width - inset, size.height - inset)
                for ((x, y, dx, dy) in listOf(
                    listOf(l, t, 1f, 1f), listOf(r, t, -1f, 1f), listOf(l, b, 1f, -1f), listOf(r, b, -1f, -1f),
                )) {
                    drawLine(accent, Offset(x, y), Offset(x + dx * len, y), w, StrokeCap.Round)
                    drawLine(accent, Offset(x, y), Offset(x, y + dy * len), w, StrokeCap.Round)
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        when {
            done -> Box(
                modifier = Modifier.size(96.dp).clip(CircleShape).background(accent),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    MinIcons.Check1,
                    contentDescription = stringResource(R.string.card_scan_done_cd),
                    tint = MaterialTheme.colorScheme.onPrimary,
                    modifier = Modifier.size(48.dp),
                )
            }
            !granted -> Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.padding(28.dp),
            ) {
                Text(
                    stringResource(R.string.card_scan_camera_needed),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                    textAlign = TextAlign.Center,
                )
                CardButton(
                    null,
                    stringResource(R.string.card_scan_camera_allow),
                    { ask.launch(Manifest.permission.CAMERA) },
                    Modifier.padding(top = 12.dp),
                )
            }
            running -> CardScanner(onFrame = onFrame, modifier = Modifier.fillMaxSize())
        }
    }
}

@MinPreviews
@Composable
private fun CardScanPaneProgressPreview() {
    MinPreviewSurface {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
            CardScanPane(
                scan = CardScan(received = 4, total = 15),
                notice = null,
                onFrame = {},
                onWrite = { _, _ -> },
                onAnother = {},
            )
        }
    }
}

@MinPreviews
@Composable
private fun CardScanPaneDonePreview() {
    MinPreviewSurface {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
            CardScanPane(
                scan = CardScan(received = 15, total = 15),
                notice = NfcNotice.Added("Екатерина Константинопольская", "7c02e91a44d5bb0211223344", CardSource.CAMERA),
                onFrame = {},
                onWrite = { _, _ -> },
                onAnother = {},
            )
        }
    }
}
