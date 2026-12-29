// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import android.Manifest
import org.min.android.ui.nfc.exportFailureText
import org.min.android.ui.theme.MinSpacing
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import org.min.android.service.openAppDetails
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.core.app.ActivityCompat
import org.min.android.R
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.chats.placeTag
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
 *
 * TASK-414 (artboards `Scan2`, `Scan2Link`, `Scan2Error`): under it, the
 * field for a friend's card link — filled only by "Paste", no clipboard
 * hint — and the Tap. A pasted card pauses the camera and asks "Add …?"
 * with the ID ([CardLink]); a link that is not a card is an error under the
 * field. [notice] answers the camera unless the link owns it.
 */
@Composable
internal fun CardScanPane(
    scan: CardScan?,
    notice: NfcNotice?,
    link: CardLink,
    onFrame: (String) -> Unit,
    onWrite: (hash: String, name: String) -> Unit,
    onAnother: () -> Unit,
    onPaste: (String) -> Unit,
    onClearLink: () -> Unit,
    onConfirmLink: () -> Unit,
    onWriteLink: () -> Unit,
    onPickFile: () -> Unit,
    onTap: () -> Unit,
) {
    val linked = link is CardLink.Reading || link is CardLink.Confirm || link is CardLink.Added
    val camera = when {
        linked -> null
        link is CardLink.Refused && notice == link.reason -> null
        notice is NfcNotice.LinkReady || notice is NfcNotice.FileReady || notice is NfcNotice.PublicRevokeFailed -> null
        notice is NfcNotice.LinkPeeked -> null
        notice is NfcNotice.Added && notice.source != CardSource.CAMERA -> null
        else -> notice
    }
    val added = camera as? NfcNotice.Added
    val failed = camera != null && added == null
    Viewfinder(running = !linked && added == null && !failed, done = added != null, linked = linked, onFrame = onFrame)
    if (linked) {
        LinkedCard(link, onConfirmLink, onWriteLink, onWrite)
    } else {
        CameraState(scan, camera, added, onWrite, onAnother)
    }
    LinkField(link, onPaste, onClearLink)
    CardButton(
        MinIcons.File,
        stringResource(R.string.card_file_pick),
        onPickFile,
        Modifier.fillMaxWidth().placeTag(ChatsPlace.CARD_FILE_PICK),
    )
    CardButton(MinIcons.Tap, stringResource(R.string.card_tap), onTap, Modifier.fillMaxWidth().placeTag(ChatsPlace.CARD_SCAN_TAP))
}

/** What the camera got so far: frame dots and progress, the contact, or why not. */
@Composable
private fun CameraState(
    scan: CardScan?,
    notice: NfcNotice?,
    added: NfcNotice.Added?,
    onWrite: (String, String) -> Unit,
    onAnother: () -> Unit,
) {
    if (scan != null && scan.total > 1) {
        FrameDots(
            total = scan.total,
            filled = scan.received,
            current = null,
            description = stringResource(R.string.intro_qr_progress, scan.received, scan.total),
            modifier = Modifier.placeTag(ChatsPlace.CARD_FRAMES),
        )
    }
    when {
        added != null -> AddedCard(added, onWrite, onAnother)
        notice != null -> {
            ScanFailure(notice, CardSource.CAMERA)
            CardButton(null, stringResource(R.string.card_scan_another), onAnother, Modifier.fillMaxWidth())
        }
        else -> ScanProgress(scan)
    }
}

@Composable
private fun ScanProgress(scan: CardScan?) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier.widthIn(max = CARD_TEXT).semantics { liveRegion = LiveRegionMode.Polite }.placeTag(ChatsPlace.CARD_SCAN_PROGRESS),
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
            modifier = Modifier.padding(top = MinSpacing.s12).placeTag(ChatsPlace.CARD_SCAN_HINT),
        )
    }
}

/**
 * Why a card was not added. TASK-556: the refusal speaks of the [source]
 * that brought the card — a camera scan or a pasted link is not told to
 * tap the phones together.
 */
@Composable
internal fun ScanFailure(notice: NfcNotice, source: CardSource) {
    val text = when (notice) {
        is NfcNotice.Expired -> stringResource(R.string.nfc_err_expired)
        is NfcNotice.OwnCard -> stringResource(R.string.nfc_err_own)
        is NfcNotice.BlockedContact -> stringResource(R.string.intro_link_blocked)
        is NfcNotice.ImportFailed -> stringResource(R.string.nfc_err_import)
        is NfcNotice.NeedsNewerApp -> stringResource(R.string.err_needs_newer_app)
        is NfcNotice.ExportFailed -> stringResource(exportFailureText(notice))
        is NfcNotice.NotOurCard -> stringResource(R.string.nfc_err_not_ours)
        else -> stringResource(
            when (source) {
                CardSource.CAMERA -> R.string.card_scan_rejected
                CardSource.LINK -> R.string.card_link_rejected
                CardSource.NFC -> R.string.nfc_err_rejected
            },
        )
    }
    Text(
        text,
        color = MaterialTheme.colorScheme.error,
        style = MaterialTheme.typography.bodyMedium,
        textAlign = TextAlign.Center,
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }.placeTag(ChatsPlace.CARD_SCAN_FAILURE),
    )
}

@Composable
private fun AddedCard(added: NfcNotice.Added, onWrite: (String, String) -> Unit, onAnother: () -> Unit) {
    val name = added.name.ifBlank { added.hashHex.take(8) }
    ContactRow(name, stringResource(R.string.card_scan_in_contacts, shortId(added.hashHex)))
    Row(
        modifier = Modifier.fillMaxWidth().placeTag(ChatsPlace.CARD_ADDED),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        CardPrimaryButton(MinIcons.Chat, stringResource(R.string.btn_write), { onWrite(added.hashHex, name) }, Modifier.weight(1f))
        CardButton(null, stringResource(R.string.card_scan_another), onAnother, Modifier.weight(1f))
    }
}

/** A contact on the card sheet: avatar, [name], one muted line under it. */
@Composable
internal fun ContactRow(name: String, subtitle: String, subtitleMono: Boolean = false) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(MinShapes.transportCard)
            .background(MaterialTheme.minColors.surface2)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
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
                subtitle,
                color = MaterialTheme.minColors.text2,
                style = if (subtitleMono) {
                    MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)
                } else {
                    MaterialTheme.typography.bodySmall
                },
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

/** The accent 48 dp button of the card sheet (artboards `Scan`, `Scan2Link`). */
@Composable
internal fun CardPrimaryButton(icon: ImageVector, label: String, onClick: () -> Unit, modifier: Modifier = Modifier) {
    Row(
        modifier = modifier
            .heightIn(min = 48.dp)
            .clip(MinShapes.button)
            .background(MaterialTheme.minColors.accent)
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s8),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8, Alignment.CenterHorizontally),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onPrimary, modifier = Modifier.size(20.dp))
        Text(
            label,
            color = MaterialTheme.colorScheme.onPrimary,
            style = MaterialTheme.typography.labelLarge,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/**
 * The 300 dp viewfinder with accent corner brackets. [running] keeps the
 * camera on; [done] replaces the picture with the check, [linked] with the
 * link mark of a pasted card. Without the camera permission it asks for it
 * in place.
 */
@Composable
internal fun Viewfinder(running: Boolean, done: Boolean, linked: Boolean, onFrame: (String) -> Unit) {
    val context = LocalContext.current
    val hasCamera = {
        ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
    }
    var camera by remember { mutableStateOf(if (hasCamera()) CameraAsk.GRANTED else CameraAsk.ASK) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        val activity = context.findActivity()
        val rationale = activity != null &&
            ActivityCompat.shouldShowRequestPermissionRationale(activity, Manifest.permission.CAMERA)
        camera = afterCameraAnswer(ok, rationale)
    }
    // TASK-633: back from the settings with the camera turned on.
    LifecycleResumeEffect(Unit) {
        if (camera != CameraAsk.GRANTED && hasCamera()) camera = CameraAsk.GRANTED
        onPauseOrDispose {}
    }
    val granted = camera == CameraAsk.GRANTED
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
            .placeTag(ChatsPlace.CARD_VIEWFINDER)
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
            linked -> LinkMark()
            !granted -> Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.padding(MinSpacing.s28).placeTag(ChatsPlace.CARD_CAMERA_ASK),
            ) {
                val forGood = camera == CameraAsk.SETTINGS
                Text(
                    stringResource(if (forGood) R.string.card_scan_camera_off else R.string.card_scan_camera_needed),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                    textAlign = TextAlign.Center,
                )
                CardButton(
                    null,
                    stringResource(if (forGood) R.string.card_scan_camera_settings else R.string.card_scan_camera_allow),
                    { if (forGood) openAppDetails(context) else ask.launch(Manifest.permission.CAMERA) },
                    Modifier.padding(top = MinSpacing.s12),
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
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(MinSpacing.s16)) {
            CardScanPane(
                scan = CardScan(received = 4, total = 15),
                notice = null,
                link = CardLink.Empty,
                onFrame = {},
                onWrite = { _, _ -> },
                onAnother = {},
                onPaste = {},
                onClearLink = {},
                onConfirmLink = {},
                onWriteLink = {},
                onPickFile = {},
                onTap = {},
            )
        }
    }
}

@MinPreviews
@Composable
private fun CardScanPaneDonePreview() {
    MinPreviewSurface {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(MinSpacing.s16)) {
            CardScanPane(
                scan = CardScan(received = 15, total = 15),
                notice = NfcNotice.Added("Екатерина Константинопольская", "7c02e91a44d5bb0211223344", CardSource.CAMERA),
                link = CardLink.Empty,
                onFrame = {},
                onWrite = { _, _ -> },
                onAnother = {},
                onPaste = {},
                onClearLink = {},
                onConfirmLink = {},
                onWriteLink = {},
                onPickFile = {},
                onTap = {},
            )
        }
    }
}

@MinPreviews
@Composable
private fun CardScanPaneLinkPreview() {
    MinPreviewSurface {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(MinSpacing.s16)) {
            CardScanPane(
                scan = null,
                notice = null,
                link = CardLink.Confirm("min://intro?c=QF7K2M9X0A1VB4", "Екатерина Константинопольская", "7c02e91a44d5bb0211223344"),
                onFrame = {},
                onWrite = { _, _ -> },
                onAnother = {},
                onPaste = {},
                onClearLink = {},
                onConfirmLink = {},
                onWriteLink = {},
                onPickFile = {},
                onTap = {},
            )
        }
    }
}

@MinPreviews
@Composable
private fun CardScanPaneBadLinkPreview() {
    MinPreviewSurface {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(MinSpacing.s16)) {
            CardScanPane(
                scan = CardScan(received = 3, total = 17),
                notice = null,
                link = CardLink.Bad("https://example.org/hello"),
                onFrame = {},
                onWrite = { _, _ -> },
                onAnother = {},
                onPaste = {},
                onClearLink = {},
                onConfirmLink = {},
                onWriteLink = {},
                onPickFile = {},
                onTap = {},
            )
        }
    }
}

/** The activity behind a composable's context (a sheet wraps it). */
private tailrec fun android.content.Context.findActivity(): android.app.Activity? = when (this) {
    is android.app.Activity -> this
    is android.content.ContextWrapper -> baseContext.findActivity()
    else -> null
}
