// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.graphics.createBitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.R
import org.min.android.media.BitmapPicture
import org.min.android.media.ImageAttachment
import org.min.android.media.MediaOrigin
import org.min.android.media.ViewerImage
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews

/**
 * TASK-830: a profile photo full screen, as Telegram opens it from the
 * avatar — the chat's own viewer (pinch, double tap, swipe or Back closes).
 *
 * The full photo ([photo], 256 px) shows at once: it is on the phone
 * already. The large one ([large], up to 1024 px) takes its place when it
 * is there — read from its file or pulled over the pair on this tap — with
 * no spinner: the full photo is a whole picture, the large one only sharpens
 * it, and with no answer (offline, an older build) nothing waits forever.
 * The swap keeps the zoom: both are the same frame.
 *
 * [onChange], for one's own photo, stands in the top panel in place of the
 * file actions: a profile photo is not a file to share or save.
 */
@Composable
fun ProfilePhotoViewerDialog(
    name: String,
    photo: ByteArray,
    large: ByteArray?,
    onClose: () -> Unit,
    onChange: (() -> Unit)? = null,
) {
    Dialog(
        onDismissRequest = onClose,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        ImmersiveSystemBars()
        ProfilePhotoViewerContent(name, photo, large, onClose, onChange)
    }
}

/** The viewer of [ProfilePhotoViewerDialog] inside its window. */
@Composable
internal fun ProfilePhotoViewerContent(
    name: String,
    photo: ByteArray,
    large: ByteArray?,
    onClose: () -> Unit,
    onChange: (() -> Unit)? = null,
) {
    // 16 KB at most: decoded at once, so the first frame is the photo.
    val small = remember(photo) { ImageAttachment.decodeForViewer(photo) }
    // Up to the large ceiling: decoded off the main thread, swapped in when ready.
    val sharp by produceState<BitmapPicture?>(null, large) {
        value = large?.let { withContext(Dispatchers.Default) { ImageAttachment.decodeForViewer(it) } }
    }
    val shown = sharp ?: small
    val image = remember(shown) {
        ViewerImage(
            MediaOrigin(name, timeMs = MediaOrigin.NO_TIME, caption = ""),
            bytes = if (shown === sharp && large != null) large else photo,
            picture = shown,
            failed = shown == null,
        )
    }
    val changeLabel = stringResource(R.string.profile_photo_change)
    ImageViewerContent(
        image,
        onClose = onClose,
        onShare = {},
        onSave = {},
        topActions = {
            if (onChange != null) ViewerIconButton(MinIcons.Camera, changeLabel, onChange)
        },
        zoomKey = name,
    )
}

/** A square "photo" for the previews: a face-coloured disc on a wall. */
private fun previewPhoto(): ByteArray {
    val bitmap = createBitmap(256, 256)
    val canvas = android.graphics.Canvas(bitmap)
    canvas.drawColor(0xFF3A4A5C.toInt())
    val paint = android.graphics.Paint().apply { isAntiAlias = true }
    paint.color = 0xFFD9A27E.toInt()
    canvas.drawCircle(128f, 112f, 64f, paint)
    paint.color = 0xFF27313D.toInt()
    canvas.drawRect(48f, 190f, 208f, 256f, paint)
    val out = java.io.ByteArrayOutputStream()
    bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, out)
    return out.toByteArray()
}

@MinPreviews
@Composable
private fun ProfilePhotoViewerPreview() {
    MinPreviewSurface {
        Box(Modifier.size(360.dp, 720.dp)) {
            ProfilePhotoViewerContent("Alexandra", previewPhoto(), large = null, onClose = {})
        }
    }
}

@MinPreviews
@Composable
private fun OwnProfilePhotoViewerPreview() {
    MinPreviewSurface {
        Box(Modifier.size(360.dp, 720.dp)) {
            ProfilePhotoViewerContent("Alexandra", previewPhoto(), large = null, onClose = {}, onChange = {})
        }
    }
}
