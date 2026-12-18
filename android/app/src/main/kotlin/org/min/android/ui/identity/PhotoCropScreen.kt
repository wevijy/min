// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import android.graphics.Bitmap
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.ClipOp
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.ViewerCropRim
import org.min.android.ui.theme.ViewerCropVeil
import org.min.android.ui.theme.ViewerGround
import org.min.android.ui.theme.ViewerInk
import org.min.android.ui.theme.ViewerInk2

/** What the crop screen hands back: the turns and the square in the turned picture. */
data class PhotoFraming(val quarterTurns: Int, val square: CropSquare)

/**
 * TASK-402 (design round 3, screen 1): after the system picker, Min's own
 * crop screen. A circle over the picture, moved and zoomed with the fingers,
 * a quarter turn, «Отмена» and «Готово». Dark in both themes, as the photo
 * viewer: a picture is judged on black. «Готово» hands back the framing; the
 * caller cuts one square from it for both the micro-avatar and the full photo.
 */
@Composable
fun PhotoCropDialog(picture: Bitmap, onDone: (PhotoFraming) -> Unit, onCancel: () -> Unit) {
    Dialog(
        onDismissRequest = onCancel,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        PhotoCropContent(picture, onDone, onCancel)
    }
}

/** Test tags of the crop screen. */
internal const val CROP_AREA_TAG = "photo_crop_area"
internal const val CROP_DONE_TAG = "photo_crop_done"

/** The crop screen inside its dialog window (apart, so a test and a screenshot draw it). */
@Composable
internal fun PhotoCropContent(picture: Bitmap, onDone: (PhotoFraming) -> Unit, onCancel: () -> Unit) {
    val image = remember(picture) { picture.asImageBitmap() }
    val crop = remember(picture) { CropState(Size(picture.width.toFloat(), picture.height.toFloat())) }
    val inset = with(LocalDensity.current) { CircleInset.toPx() }
    Column(modifier = Modifier.fillMaxSize().background(ViewerGround).safeDrawingPadding()) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(horizontal = MinSpacing.s4)) {
            IconButton(onClick = onCancel) { Icon(MinIcons.X, stringResource(R.string.close), tint = ViewerInk) }
            Text(stringResource(R.string.account_photo), color = ViewerInk, style = MaterialTheme.typography.titleLarge)
        }
        Box(modifier = Modifier.weight(1f).fillMaxWidth().testTag(CROP_AREA_TAG)) {
            val hint = stringResource(R.string.photo_crop_hint)
            Canvas(
                modifier = Modifier
                    .fillMaxSize()
                    .onSizeChanged { crop.layout(minOf(it.width, it.height) - 2 * inset) }
                    .pointerInput(crop) {
                        detectTransformGestures { centroid, pan, zoom, _ ->
                            crop.transform(centroid - Offset(size.width / 2f, size.height / 2f), pan, zoom)
                        }
                    },
            ) {
                val diameter = size.minDimension - 2 * inset
                val centre = Offset(size.width / 2f, size.height / 2f)
                translate(centre.x + crop.offset.x, centre.y + crop.offset.y) {
                    scale(crop.scale, crop.scale, pivot = Offset.Zero) {
                        rotate(90f * crop.quarterTurns, pivot = Offset.Zero) {
                            drawImage(image, topLeft = Offset(-image.width / 2f, -image.height / 2f))
                        }
                    }
                }
                val hole = Path().apply {
                    addOval(androidx.compose.ui.geometry.Rect(centre, diameter / 2f))
                }
                clipPath(hole, clipOp = ClipOp.Difference) { drawRect(ViewerCropVeil) }
                drawCircle(ViewerCropRim, radius = diameter / 2f, center = centre, style = Stroke(width = RimWidth.toPx()))
            }
            Text(
                hint,
                color = ViewerInk2,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.align(Alignment.BottomCenter).padding(bottom = MinSpacing.s16),
            )
        }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
            modifier = Modifier.fillMaxWidth().padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s8, bottom = MinSpacing.s16),
        ) {
            IconButton(onClick = crop::turnLeft) {
                Icon(MinIcons.Rotate, stringResource(R.string.photo_crop_rotate), tint = ViewerInk)
            }
            Spacer(Modifier.weight(1f))
            TextButton(onClick = onCancel) { Text(stringResource(R.string.cancel), color = ViewerInk) }
            Button(
                onClick = { onDone(PhotoFraming(crop.quarterTurns, crop.square())) },
                shape = MinShapes.button,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary,
                ),
                modifier = Modifier.testTag(CROP_DONE_TAG),
            ) { Text(stringResource(R.string.photo_crop_done)) }
        }
    }
}

/** The circle's margin from the crop area's short side: 300 dp on a 360 dp phone. */
private val CircleInset = 30.dp

private val RimWidth = 1.5.dp
