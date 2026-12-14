// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.Image
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.background
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.media.ImageAttachment
import org.min.android.media.durationText
import org.min.android.media.isPictureFile
import org.min.android.media.isVideoFile
import org.min.android.service.FileLive
import org.min.android.service.FilePhase
import org.min.android.service.FileTransferReducer
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.min_ffi.FileMeta
import uniffi.min_ffi.FilePreview
import uniffi.min_ffi.FilePull
import uniffi.min_ffi.FilePullState
import uniffi.min_ffi.FileRefusal
import uniffi.min_ffi.FileUploadState
import uniffi.min_ffi.FileUploadStatus

/** TASK-334: what a file bubble can ask for; ChatScreen binds them to `FileActions`. */
@Stable
class FileRefActions(
    val info: suspend (fileIdHex: String) -> FileMeta?,
    /** TASK-634: the preview of a downloaded video whose reference brought none. */
    val localPreview: suspend (fileIdHex: String) -> FilePreview?,
    /** TASK-759: a frame of a downloaded video, from the file, `edgePx` wide; `null` keeps the wire preview. */
    val localFrame: suspend (fileIdHex: String, edgePx: Int) -> Bitmap?,
    val download: (fileIdHex: String, acceptSlow: Boolean) -> Unit,
    val pause: (fileIdHex: String) -> Unit,
    val open: (fileIdHex: String) -> Unit,
    /** TASK-335: a video in the in-app player; anything else as [open]. */
    val play: (fileIdHex: String) -> Unit,
    val share: (fileIdHex: String) -> Unit,
    val save: (fileIdHex: String) -> Unit,
    /** TASK-336: upload a sent file to the node its message names. */
    val upload: (fileIdHex: String) -> Unit,
    /** TASK-336: stop that upload. */
    val cancelUpload: (fileIdHex: String) -> Unit,
    /** TASK-336: uploads go only by the bubble's button. */
    val uploadByHand: () -> Boolean,
    /** TASK-710: the bytes of a picture file that is here; `null` keeps its file tile. */
    val picture: suspend (fileIdHex: String) -> ByteArray? = { null },
    /** TASK-710: a tap on that picture, as on an inline one: the in-app viewer. */
    val openPicture: (fileIdHex: String) -> Unit = {},
)

/**
 * TASK-334: a file sent by reference, inside its bubble. The name, size and
 * the stored state of the download come from `fileInfo`; [live] (the node's
 * events) overrides the stored state once it arrives. Downloading,
 * pausing, continuing, opening, sharing and saving are each a tap.
 *
 * Its own composable rather than a branch in [Bubble]: `Bubble` is near
 * ART's 256-register limit for one method.
 */
@Composable
fun FileRefChip(
    fileIdHex: String,
    fallbackName: String?,
    mine: Boolean,
    live: FileLive?,
    peerReceived: Long?,
    peerHasIt: Boolean,
    liveUpload: FileUploadStatus?,
    epoch: Int,
    actions: FileRefActions,
    modifier: Modifier = Modifier,
) {
    val meta by produceState<FileMeta?>(initialValue = null, key1 = fileIdHex, key2 = epoch) {
        value = actions.info(fileIdHex)
    }
    val shown = live ?: meta?.let { FileTransferReducer.fromStored(it.pull, it.dropped) }
    val peerHas = peerHasIt || meta?.peerHasIt == true
    val size = meta?.size?.toLong()
    val ctx = LocalContext.current
    val sizeText = size?.let { humanSize(ctx, it) }
    val whole = shown?.phase == FilePhase.WHOLE || shown?.phase == FilePhase.DONE
    val isVideo = meta?.let { isVideoFile(it.name, it.mime) } == true
    // TASK-710: a picture file, once here, is drawn as the picture it is.
    val asPicture = whole && meta?.let { isPictureFile(it.mime) && !isVideo } == true
    val picture by produceState<BubblePicture?>(initialValue = null, key1 = fileIdHex, key2 = asPicture) {
        value = if (asPicture) {
            actions.picture(fileIdHex)?.let { bytes ->
                withContext(Dispatchers.Default) { runCatching { decodeBubblePicture(bytes) }.getOrNull() }
            }
        } else {
            null
        }
    }
    // TASK-634: a video whose reference brought no preview (the CLI's `/file`)
    // gets one from the file itself once it is here.
    val buildHere = whole && isVideo && meta?.preview == null
    val built by produceState<FilePreview?>(initialValue = null, key1 = fileIdHex, key2 = buildHere) {
        value = if (buildHere) actions.localPreview(fileIdHex) else null
    }
    val preview = meta?.preview ?: built
    val wireImage = remember(preview?.image) {
        preview?.image?.let { ImageAttachment.decodeInbound(it)?.asImageBitmap() }
    }
    // TASK-759: the preview is a few dozen pixels for the wire; once the video
    // is here, its tile draws a frame from the file at the tile's own size.
    val previewImage = rememberLocalFrame(fileIdHex, whole && isVideo, actions) ?: wireImage
    // A video's tile carries its length; anything else without a frame puts it on the name line.
    val durationLine = preview?.durationMs?.takeIf { !isVideo && previewImage == null && it > 0u }
        ?.let { durationText(it.toLong()) }
    var menuOpen by remember { mutableStateOf(false) }
    val shownPicture = picture
    // TASK-710: the peer's picture stands alone in the bubble, as an inline one does.
    if (shownPicture != null && !mine) {
        FilePicture(shownPicture, onOpen = { actions.openPicture(fileIdHex) }, modifier = modifier)
        return
    }
    Column(
        modifier = modifier
            .clip(MinShapes.inBubbleChip)
            // TASK-719 (design audit №35): surface2 is the incoming bubble's own
            // colour, so a tile in it vanished; surface stands off both bubbles.
            .background(MaterialTheme.colorScheme.surface)
            .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s8),
    ) {
        if (shownPicture != null) {
            // One's own keeps the lines of where the peer stands under it.
            FilePicture(shownPicture, onOpen = { actions.openPicture(fileIdHex) }, Modifier.padding(bottom = MinSpacing.s8))
        } else if (previewImage != null || isVideo) {
            FilePreviewTile(
                image = previewImage,
                durationMs = preview?.durationMs?.toLong() ?: 0L,
                video = isVideo,
                playable = whole && isVideo,
                onPlay = { actions.play(fileIdHex) },
            )
        }
        if (shownPicture == null) Box {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.clickable(enabled = whole, role = Role.Button) { menuOpen = true },
            ) {
                Icon(MinIcons.File, null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(18.dp))
                // TASK-719 (design audit №36): the size and the length on their own
                // line, so a long name no longer cuts them off.
                Column(modifier = Modifier.padding(start = MinSpacing.s8)) {
                    (meta?.name ?: fallbackName)?.let { name ->
                        Text(
                            text = name,
                            color = MaterialTheme.colorScheme.onSurface,
                            style = MaterialTheme.typography.bodyMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    listOfNotNull(sizeText, durationLine).takeIf { it.isNotEmpty() }?.let { facts ->
                        Text(
                            text = facts.joinToString("  ·  "),
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.labelSmall,
                            maxLines = 1,
                        )
                    }
                }
            }
            DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.file_open)) },
                    onClick = {
                        menuOpen = false
                        if (isVideo) actions.play(fileIdHex) else actions.open(fileIdHex)
                    },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.file_share)) },
                    onClick = { menuOpen = false; actions.share(fileIdHex) },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.file_save)) },
                    onClick = { menuOpen = false; actions.save(fileIdHex) },
                )
            }
        }
        if (shown != null) {
            FileRefState(fileIdHex, shown, size, sizeText, mine, peerReceived, peerHas, actions)
        }
        if (mine && !peerHas) {
            FileUploadLine(fileIdHex, liveUpload, meta?.upload, actions)
        }
    }
}

/**
 * TASK-442: a picked file the core is still sealing — the name and size
 * the [FileRefChip] will show, with "preparing" under them. TASK-491: a
 * cross cancels it, as the upload line's does.
 */
@Composable
fun PreparingFileChip(name: String, sizeBytes: Long, onCancel: () -> Unit, modifier: Modifier = Modifier) {
    val secondary = MaterialTheme.minColors.text2
    Column(
        modifier = modifier
            .clip(MinShapes.inBubbleChip)
            // TASK-719 (design audit №35): surface2 is the incoming bubble's own
            // colour, so a tile in it vanished; surface stands off both bubbles.
            .background(MaterialTheme.colorScheme.surface)
            .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s8),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(MinIcons.File, null, tint = secondary, modifier = Modifier.size(18.dp))
            Text(
                text = "$name  ·  ${humanSize(LocalContext.current, sizeBytes)}",
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(start = MinSpacing.s8),
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(modifier = Modifier.weight(1f)) {
                LinearProgressIndicator(
                    color = MaterialTheme.minColors.ok,
                    trackColor = MaterialTheme.minColors.border,
                    modifier = Modifier.padding(top = MinSpacing.s8).fillMaxWidth().height(3.dp),
                )
                Text(
                    text = stringResource(R.string.file_preparing),
                    color = secondary,
                    style = MaterialTheme.typography.labelSmall,
                    modifier = Modifier.padding(top = MinSpacing.s4),
                )
            }
            IconButton(onClick = onCancel) {
                Icon(MinIcons.X, stringResource(R.string.file_preparing_cancel), tint = secondary)
            }
        }
    }
}

@MinPreviews
@Composable
private fun PreparingFileChipPreview() {
    MinPreviewSurface {
        Column(modifier = Modifier.padding(MinSpacing.s16)) {
            PreparingFileChip("holiday-video-from-the-mountains.mp4", 198_000_000, onCancel = {})
        }
    }
}

/**
 * TASK-634: a video that came without a preview, in its bubble before the
 * download and after it, the frame and length built from the file.
 */
@MinPreviews
@Composable
private fun VideoWithoutPreviewPreview() {
    MinPreviewSurface {
        // The theme's own colour, read inside it: outside, M3's stock purple.
        val frameColor = MaterialTheme.colorScheme.primary.toArgb()
        val frame = remember(frameColor) {
            val bitmap = android.graphics.Bitmap.createBitmap(PREVIEW_FRAME_W, PREVIEW_FRAME_H, android.graphics.Bitmap.Config.ARGB_8888)
            bitmap.eraseColor(frameColor)
            java.io.ByteArrayOutputStream().also { bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()
        }
        Column(modifier = Modifier.padding(MinSpacing.s8), verticalArrangement = Arrangement.spacedBy(MinSpacing.s4)) {
            listOf(FilePullState.ASK_TO_DOWNLOAD, FilePullState.DONE).forEachIndexed { i, state ->
                val actions = previewFileActions(
                    FileMeta("pc-test-40s.mp4", "video/mp4", PREVIEW_VIDEO_BYTES, FilePull(state, 0uL), false, false, null, null),
                    FilePreview(PREVIEW_VIDEO_MS, frame),
                )
                Bubble(
                    ChatMsg("v$i", mine = false, text = "", timeMs = PREVIEW_VIDEO_TIME_MS),
                    fileRef = { m -> FileRefChip("ab".repeat(32), null, false, null, null, false, null, 0, actions, m) },
                )
            }
        }
    }
}

private fun previewFileActions(meta: FileMeta, built: FilePreview) = FileRefActions(
    info = { meta },
    localPreview = { built },
    localFrame = { _, _ -> null },
    download = { _, _ -> },
    pause = {},
    open = {},
    play = {},
    share = {},
    save = {},
    upload = {},
    cancelUpload = {},
    uploadByHand = { true },
)

private const val PREVIEW_FRAME_W = 32
private const val PREVIEW_FRAME_H = 18
private const val PREVIEW_VIDEO_BYTES = 26_000_000uL
private const val PREVIEW_VIDEO_MS = 40_000u
private const val PREVIEW_VIDEO_TIME_MS = 1_790_685_240_000L

/**
 * TASK-336: where the upload of a sent file to the node stands: progress
 * with a cross, on the node, refused; by hand, the button that starts it.
 * [live] (the node's events) overrides [stored] once it arrives.
 */
@Composable
private fun FileUploadLine(
    fileIdHex: String,
    live: FileUploadStatus?,
    stored: FileUploadState?,
    actions: FileRefActions,
) {
    val secondary = MaterialTheme.minColors.text2
    val note: @Composable (Int) -> Unit = { text ->
        Text(
            text = stringResource(text),
            color = secondary,
            style = MaterialTheme.typography.labelSmall,
            modifier = Modifier.padding(top = MinSpacing.s4),
        )
    }
    val uploading = live is FileUploadStatus.Uploading || (live == null && stored == FileUploadState.UPLOADING)
    when {
        uploading -> Row(verticalAlignment = Alignment.CenterVertically) {
            val percent = (live as? FileUploadStatus.Uploading)
                ?.takeIf { it.size > 0uL }
                ?.let { (it.sent * 100uL / it.size).toInt().coerceIn(0, 100) }
            Column(modifier = Modifier.weight(1f)) {
                if (percent != null) {
                    LinearProgressIndicator(
                        progress = { percent / 100f },
                        color = MaterialTheme.minColors.ok,
                        trackColor = MaterialTheme.minColors.border,
                        modifier = Modifier.padding(top = MinSpacing.s8).fillMaxWidth().height(3.dp),
                    )
                } else {
                    LinearProgressIndicator(
                        color = MaterialTheme.minColors.ok,
                        trackColor = MaterialTheme.minColors.border,
                        modifier = Modifier.padding(top = MinSpacing.s8).fillMaxWidth().height(3.dp),
                    )
                }
                Text(
                    text = percent?.let { stringResource(R.string.file_uploading, it) }
                        ?: stringResource(R.string.file_uploading_no_percent),
                    color = secondary,
                    style = MaterialTheme.typography.labelSmall,
                    modifier = Modifier.padding(top = MinSpacing.s4),
                )
            }
            IconButton(onClick = { actions.cancelUpload(fileIdHex) }) {
                Icon(MinIcons.X, stringResource(R.string.file_upload_cancel), tint = secondary)
            }
        }
        live is FileUploadStatus.OnNode || (live == null && stored == FileUploadState.ON_NODE) ->
            note(R.string.file_on_node)
        live is FileUploadStatus.Refused || (live == null && stored == FileUploadState.REFUSED) ->
            note(R.string.file_node_refused)
        live == null && stored == FileUploadState.WAITING && actions.uploadByHand() ->
            TextButton(onClick = { actions.upload(fileIdHex) }) {
                Text(stringResource(R.string.file_upload_to_node))
            }
        else -> Unit
    }
}

/**
 * TASK-335: the frame the sender attached, with the length over it; a tap
 * plays the video once it is downloaded. TASK-634: without a frame (none
 * came, none built yet) the tile stands on a plain field, so a video still
 * reads as a video. TASK-710: ▶ only on a [video]; a picture's frame is
 * not one.
 */
@Composable
private fun FilePreviewTile(image: ImageBitmap?, durationMs: Long, video: Boolean, playable: Boolean, onPlay: () -> Unit) {
    val aspect = image?.let { (it.width.toFloat() / it.height).coerceIn(PREVIEW_ASPECT_MIN, PREVIEW_ASPECT_MAX) }
        ?: VIDEO_ASPECT_NO_FRAME
    Box(
        modifier = Modifier
            .testTag(VIDEO_TILE_TAG)
            .padding(bottom = MinSpacing.s8)
            .width(PREVIEW_WIDTH)
            .aspectRatio(aspect)
            .clip(MinShapes.inBubbleChip)
            .background(MaterialTheme.minColors.border)
            .clickable(enabled = playable, role = Role.Button, onClick = onPlay),
    ) {
        if (image != null) {
            Image(image, null, contentScale = ContentScale.Crop, modifier = Modifier.matchParentSize().testTag(VIDEO_FRAME_TAG))
        }
        if (video) {
            Icon(
                MinIcons.Play,
                if (playable) stringResource(R.string.video_play) else null,
                tint = if (image != null) Color.White else MaterialTheme.minColors.text2,
                modifier = Modifier.align(Alignment.Center).size(36.dp).testTag(VIDEO_PLAY_TAG),
            )
        }
        if (durationMs > 0) {
            Text(
                text = durationText(durationMs),
                color = Color.White,
                style = MaterialTheme.typography.labelSmall,
                modifier = Modifier
                    .align(Alignment.BottomStart)
                    .padding(MinSpacing.s8)
                    .background(Color.Black.copy(alpha = 0.5f), MinShapes.inBubbleChip)
                    .padding(horizontal = MinSpacing.s4, vertical = MinSpacing.s2),
            )
        }
    }
}

/**
 * TASK-759: the frame of a downloaded video ([here]) from the file, as wide
 * in pixels as its tile ([PREVIEW_WIDTH]); `null` before it is built, when
 * the video is not here, or when the file gave none.
 */
@Composable
private fun rememberLocalFrame(fileIdHex: String, here: Boolean, actions: FileRefActions): ImageBitmap? {
    val edgePx = with(LocalDensity.current) { PREVIEW_WIDTH.roundToPx() }
    val frame by produceState<ImageBitmap?>(initialValue = null, fileIdHex, here, edgePx) {
        value = if (here) actions.localFrame(fileIdHex, edgePx)?.asImageBitmap() else null
    }
    return frame
}

/** TASK-634: the tile of a video in its bubble, with or without a frame. */
internal const val VIDEO_TILE_TAG = "file_video_tile"

/** TASK-634: the frame on that tile. */
internal const val VIDEO_FRAME_TAG = "file_video_frame"

/** TASK-710: the ▶ on that tile, a video's only. */
internal const val VIDEO_PLAY_TAG = "file_video_play"

/**
 * TASK-710: the long press of the bubble a file is drawn in, `null` without
 * a menu. A picture inside takes the bubble's taps, so it passes the hold on.
 */
internal val LocalBubbleHold = compositionLocalOf<(() -> Unit)?> { null }

/**
 * TASK-710: a picture file that is here, drawn as an inline picture is
 * ([BubbleImage]): within the same height, a tap opens the in-app viewer
 * and a long press is the bubble's menu.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun FilePicture(picture: BubblePicture, onOpen: () -> Unit, modifier: Modifier = Modifier) {
    val shown = modifier
        .heightIn(max = FILE_PICTURE_MAX_HEIGHT)
        .clip(MinShapes.media)
        .chatTag(ChatElement.FILE_PICTURE)
        .combinedClickable(
            onClickLabel = stringResource(R.string.viewer_open),
            hapticFeedbackEnabled = false,
            onLongClick = LocalBubbleHold.current,
            onClick = onOpen,
        )
    when (picture) {
        is BubblePicture.Moving -> BubbleGif(picture.drawable, shown)
        is BubblePicture.Still -> Image(
            bitmap = picture.bitmap,
            contentDescription = stringResource(R.string.chat_image_attachment),
            contentScale = ContentScale.Fit,
            modifier = shown,
        )
    }
}

/** The height an inline picture takes in its bubble ([BubbleImage]). */
private val FILE_PICTURE_MAX_HEIGHT = 240.dp

private val PREVIEW_WIDTH = 200.dp
private const val PREVIEW_ASPECT_MIN = 0.5f
private const val PREVIEW_ASPECT_MAX = 2f

/** A video's tile before it has a frame: the common 16:9. */
private const val VIDEO_ASPECT_NO_FRAME = 16f / 9f

/** The line under the name: a button, the progress, or why not. */
@Composable
private fun FileRefState(
    fileIdHex: String,
    shown: FileLive,
    size: Long?,
    sizeText: String?,
    mine: Boolean,
    peerReceived: Long?,
    peerHas: Boolean,
    actions: FileRefActions,
) {
    val percent = size?.takeIf { it > 0 }?.let { (shown.received * 100 / it).toInt().coerceIn(0, 100) } ?: 0
    val secondary = MaterialTheme.minColors.text2
    when (shown.phase) {
        FilePhase.ASK -> Column {
            TextButton(onClick = { actions.download(fileIdHex, false) }) {
                Text(
                    when {
                        shown.received > 0 -> stringResource(R.string.file_continue, percent)
                        shown.dropped -> stringResource(R.string.file_download_again, sizeText.orEmpty())
                        else -> stringResource(R.string.file_download, sizeText.orEmpty())
                    },
                )
            }
            if (shown.dropped) {
                Text(
                    text = stringResource(R.string.file_dropped_needs_sender),
                    color = secondary,
                    style = MaterialTheme.typography.labelSmall,
                )
            }
        }
        FilePhase.DOWNLOADING -> Row(verticalAlignment = Alignment.CenterVertically) {
            Column(modifier = Modifier.weight(1f)) {
                LinearProgressIndicator(
                    progress = { percent / 100f },
                    color = MaterialTheme.minColors.ok,
                    trackColor = MaterialTheme.minColors.border,
                    modifier = Modifier
                        .padding(top = MinSpacing.s8)
                        .fillMaxWidth()
                        .height(3.dp),
                )
                Text(
                    text = when {
                        shown.retryInSecs != null -> stringResource(R.string.file_waiting_sender, shown.retryInSecs)
                        shown.queued -> stringResource(R.string.file_queued)
                        shown.received == 0L && shown.etaSecs == null -> stringResource(R.string.file_starting)
                        shown.etaSecs != null -> stringResource(R.string.file_progress, percent, etaText(shown.etaSecs))
                        else -> stringResource(R.string.file_progress_no_eta, percent)
                    },
                    color = secondary,
                    style = MaterialTheme.typography.labelSmall,
                    modifier = Modifier.padding(top = MinSpacing.s4),
                )
            }
            IconButton(onClick = { actions.pause(fileIdHex) }) {
                // TASK-719 (design audit №33): a pause is drawn as a pause, not a cross.
                Icon(MinIcons.Pause, stringResource(R.string.file_pause), tint = secondary)
            }
        }
        FilePhase.ASK_SLOW -> Column {
            Text(
                text = shown.etaSecs?.let { stringResource(R.string.file_ask_slow, etaText(it)) }
                    ?: stringResource(R.string.file_ask_slow_no_eta),
                color = secondary,
                style = MaterialTheme.typography.labelSmall,
                modifier = Modifier.padding(top = MinSpacing.s4),
            )
            TextButton(onClick = { actions.download(fileIdHex, true) }) {
                Text(stringResource(R.string.file_continue_anyway))
            }
        }
        FilePhase.REFUSED -> Text(
            text = stringResource(
                when (shown.refusal) {
                    FileRefusal.NOT_SERVED -> R.string.file_refused_not_served
                    FileRefusal.OVER_LIMIT -> R.string.file_refused_over_limit
                    FileRefusal.CORRUPT -> R.string.file_refused_corrupt
                    null -> R.string.file_refused
                },
            ),
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.labelSmall,
            modifier = Modifier.padding(top = MinSpacing.s4),
        )
        FilePhase.WHOLE -> {
            val line = when {
                !mine -> null
                peerHas -> stringResource(R.string.file_peer_has_it)
                peerReceived != null && size != null && size > 0 ->
                    stringResource(R.string.file_peer_progress, (peerReceived * 100 / size).toInt())
                else -> null
            }
            if (line != null) {
                Text(
                    text = line,
                    color = secondary,
                    style = MaterialTheme.typography.labelSmall,
                    modifier = Modifier.padding(top = MinSpacing.s4),
                )
            }
        }
        FilePhase.GONE -> Text(
            text = stringResource(R.string.file_gone),
            color = secondary,
            style = MaterialTheme.typography.labelSmall,
            modifier = Modifier.padding(top = MinSpacing.s4),
        )
        FilePhase.DONE -> Unit
    }
}

/** "≈ 3 h 10 min", "12 min", "under a minute". */
@Composable
private fun etaText(secs: Long): String = when {
    secs < 60 -> stringResource(R.string.file_eta_under_min)
    secs < 3600 -> stringResource(R.string.file_eta_min, (secs / 60).toInt())
    else -> stringResource(R.string.file_eta_hours, (secs / 3600).toInt(), ((secs % 3600) / 60).toInt())
}
