// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.animation.AnimatedVisibility
import org.min.android.ui.theme.MinSpacing
import androidx.compose.animation.core.animate
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.calculateCentroid
import androidx.compose.foundation.gestures.calculateCentroidSize
import androidx.compose.foundation.gestures.calculatePan
import androidx.compose.foundation.gestures.calculateZoom
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.geometry.center
import androidx.compose.ui.geometry.isSpecified
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.input.pointer.PointerEvent
import androidx.compose.ui.input.pointer.PointerInputScope
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.positionChanged
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.CustomAccessibilityAction
import androidx.compose.ui.semantics.customActions
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.toSize
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import kotlinx.coroutines.launch
import org.min.android.R
import org.min.android.media.AnimatedPicture
import org.min.android.media.BitmapPicture
import org.min.android.media.MediaOrigin
import org.min.android.media.ViewerImage
import org.min.android.media.ViewerPicture
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.rememberReduceMotion
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.ViewerGround
import org.min.android.ui.theme.ViewerInk
import org.min.android.ui.theme.ViewerInk2
import org.min.android.ui.theme.ViewerScrim
import kotlin.math.abs

/**
 * TASK-415: a received or sent picture full screen (boards `ImageViewer`,
 * `ImageZoomed`). Pinch and double tap zoom, a drag pans a zoomed picture
 * within its edges, and a vertical swipe at fit closes, as Back does. A tap
 * shows or hides the panels: the sender and the time above, the caption
 * and the picture's own size below. TASK-445: "Share" and "Save" sit in
 * the top panel, as in the video player, and take the picture out the way
 * a file goes ([onShare], [onSave]). TASK-729: a picture that came as a
 * file also opens in another app ([onOpenOutside]); an inline one has no
 * file to hand over, and no such action.
 *
 * The picture is decoded at its own size up to the viewer's pixel ceiling
 * (`ImageAttachment.decodeForViewer`), from the bytes the bubble already
 * holds; nothing new is fetched or stored.
 */
@Composable
fun ImageViewerDialog(
    image: ViewerImage,
    onClose: () -> Unit,
    onShare: () -> Unit,
    onSave: () -> Unit,
    onOpenOutside: (() -> Unit)? = null,
) {
    Dialog(
        onDismissRequest = onClose,
        // Edge to edge under hidden bars (`ImmersiveSystemBars`); the panels
        // keep clear of a cutout themselves (`viewerInsets`).
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        ImmersiveSystemBars()
        ImageViewerContent(image, onClose, onShare, onSave, onOpenOutside)
    }
}

/**
 * The viewer inside its dialog window. TASK-830: [topActions], when given,
 * stand in the top panel in place of Share, Save and Open (a profile photo
 * is no file to take out); the zoom lives as long as [zoomKey], so a sharper
 * picture of the same frame swaps in under the finger without a jump.
 */
@Composable
internal fun ImageViewerContent(
    image: ViewerImage,
    onClose: () -> Unit,
    onShare: () -> Unit,
    onSave: () -> Unit,
    onOpenOutside: (() -> Unit)? = null,
    topActions: (@Composable RowScope.() -> Unit)? = null,
    zoomKey: Any? = image,
) {
    var chrome by rememberSaveable { mutableStateOf(true) }
    val zoom = remember(zoomKey) { ZoomState() }
    val dismissPx = with(LocalDensity.current) { DISMISS_DISTANCE.toPx() }
    // The ground fades as the swipe carries the picture away.
    val ground = (1f - abs(zoom.dismissDrag) / (dismissPx * 4)).coerceIn(0.4f, 1f)
    Box(modifier = Modifier.fillMaxSize().background(ViewerGround.copy(alpha = ground))) {
        val painter = viewerPainter(image.picture)
        when {
            painter != null -> ZoomableImage(
                painter = painter,
                zoom = zoom,
                dismissPx = dismissPx,
                onToggleChrome = { chrome = !chrome },
                onClose = onClose,
            )
            image.failed -> Text(
                stringResource(R.string.viewer_failed),
                color = ViewerInk2,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.align(Alignment.Center).padding(MinSpacing.s24),
            )
            else -> CircularProgressIndicator(color = ViewerInk, modifier = Modifier.align(Alignment.Center))
        }
        ViewerPanels(
            image,
            visible = chrome && zoom.dismissDrag == 0f,
            onClose = onClose,
            onShare = onShare,
            onSave = onSave,
            onOpenOutside = onOpenOutside,
            topActions = topActions,
        )
    }
}

/** The top and bottom panels. Decided 2026-11-01: no zoom hint — people know pinch and double tap. */
@Composable
private fun androidx.compose.foundation.layout.BoxScope.ViewerPanels(
    image: ViewerImage,
    visible: Boolean,
    onClose: () -> Unit,
    onShare: () -> Unit,
    onSave: () -> Unit,
    onOpenOutside: (() -> Unit)?,
    topActions: (@Composable RowScope.() -> Unit)?,
) {
    val enter = fadeIn(MinMotion.state())
    val exit = fadeOut(MinMotion.state())
    AnimatedVisibility(visible, enter = enter, exit = exit, modifier = Modifier.align(Alignment.TopCenter)) {
        ViewerTopBar(image.origin, stringResource(R.string.viewer_close), onClose) {
            if (topActions != null) {
                topActions()
            } else {
                if (onOpenOutside != null) {
                    Box(Modifier.chatTag(ChatElement.VIEWER_OPEN_OUTSIDE)) {
                        ViewerIconButton(MinIcons.OpenOutside, stringResource(R.string.viewer_open_outside), onOpenOutside)
                    }
                }
                ViewerIconButton(MinIcons.Share, stringResource(R.string.file_share), onShare)
                ViewerIconButton(MinIcons.Download, stringResource(R.string.file_save), onSave)
            }
        }
    }
    AnimatedVisibility(visible, enter = enter, exit = exit, modifier = Modifier.align(Alignment.BottomCenter)) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(ViewerScrim)
                .windowInsetsPadding(viewerInsets(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal))
                .padding(start = MinSpacing.s20, end = MinSpacing.s20, top = MinSpacing.s16, bottom = MinSpacing.s24),
        ) {
            if (image.origin.caption.isNotBlank()) {
                // TASK-719 (design audit #36): a long caption does not cover the
                // picture; the whole of it stays in the bubble.
                Text(
                    image.origin.caption,
                    color = ViewerInk,
                    style = MaterialTheme.typography.bodyLarge,
                    maxLines = CAPTION_MAX_LINES,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            val size = humanSize(LocalContext.current, image.byteSize.toLong())
            val meta = image.picture?.let {
                stringResource(R.string.viewer_image_meta, it.sourceWidth, it.sourceHeight, size)
            } ?: size
            Text(
                meta,
                color = ViewerInk2,
                style = MaterialTheme.typography.labelMedium,
                modifier = Modifier.padding(top = if (image.origin.caption.isNotBlank()) MinSpacing.s4 else 0.dp),
            )
        }
    }
}

/**
 * What the viewer draws of [picture]: the still, or the GIF playing
 * (TASK-671; "Remove animations" leaves its first frame). `null` while
 * decoding and when it failed.
 */
@Composable
private fun viewerPainter(picture: ViewerPicture?): Painter? = when (picture) {
    is BitmapPicture -> remember(picture) { BitmapPainter(picture.bitmap.asImageBitmap()) }
    is AnimatedPicture -> rememberAnimatedPainter(picture.drawable, play = !rememberReduceMotion())
    else -> null
}

@Composable
private fun ZoomableImage(
    painter: Painter,
    zoom: ZoomState,
    dismissPx: Float,
    onToggleChrome: () -> Unit,
    onClose: () -> Unit,
) {
    val content = painter.intrinsicSize
    val scope = rememberCoroutineScope()
    var viewport by remember { mutableStateOf(Size.Zero) }
    // TASK-830: a sharper picture of the same frame keeps the zoom; its own size re-clamps the pan.
    LaunchedEffect(content) { if (viewport != Size.Zero) zoom.layout(viewport, content) }
    fun animateTo(target: ZoomTarget) {
        scope.launch {
            val from = ZoomTarget(zoom.scale, zoom.offset)
            animate(0f, 1f, animationSpec = MinMotion.state()) { f, _ -> zoom.snapTo(from.lerp(target, f)) }
        }
    }
    fun settle() {
        if (zoom.shouldDismiss(dismissPx)) {
            onClose()
            return
        }
        val from = zoom.dismissDrag
        if (from == 0f) return
        scope.launch { animate(from, 0f, animationSpec = MinMotion.state()) { v, _ -> zoom.dragTo(v) } }
    }
    val controlsLabel = stringResource(R.string.viewer_controls)
    val zoomLabel = stringResource(if (zoom.zoomed) R.string.viewer_zoom_out else R.string.viewer_zoom_in)
    Image(
        painter = painter,
        contentDescription = stringResource(R.string.chat_image_attachment),
        contentScale = ContentScale.Fit,
        modifier = Modifier
            .fillMaxSize()
            .onSizeChanged {
                viewport = it.toSize()
                zoom.layout(viewport, content)
            }
            // TalkBack: a tap is the panels, the zoom is a named action.
            .semantics {
                onClick(label = controlsLabel) {
                    onToggleChrome()
                    true
                }
                customActions = listOf(
                    CustomAccessibilityAction(zoomLabel) {
                        animateTo(zoom.doubleTapTarget(viewport.center))
                        true
                    },
                )
            }
            .pointerInput(zoom) {
                detectTapGestures(
                    onTap = { onToggleChrome() },
                    onDoubleTap = { animateTo(zoom.doubleTapTarget(it)) },
                )
            }
            // Inner to the taps on purpose: it sees a move first and consumes
            // it, so a pinch or a swipe never ends as a tap.
            .pointerInput(zoom) { zoomPanAndDismiss(zoom, onRelease = ::settle) }
            .graphicsLayer {
                scaleX = zoom.scale
                scaleY = zoom.scale
                translationX = zoom.offset.x
                translationY = zoom.offset.y + zoom.dismissDrag
            },
    )
}

/**
 * One gesture at a time, past the touch slop: two fingers, or one on a
 * zoomed picture, zoom and pan; one finger at fit drags the picture toward
 * closing. [onRelease] runs when the last finger lifts.
 */
private suspend fun PointerInputScope.zoomPanAndDismiss(zoom: ZoomState, onRelease: () -> Unit) {
    awaitEachGesture {
        awaitFirstDown(requireUnconsumed = false)
        var pastSlop = false
        var zoomTravel = 1f
        var panTravel = Offset.Zero
        do {
            val event = awaitPointerEvent()
            if (event.changes.any { it.isConsumed }) break
            val step = event.calculateZoom()
            val pan = event.calculatePan()
            if (!pastSlop) {
                zoomTravel *= step
                panTravel += pan
                val zoomMotion = abs(1 - zoomTravel) * event.calculateCentroidSize(useCurrent = false)
                pastSlop = zoomMotion > viewConfiguration.touchSlop ||
                    panTravel.getDistance() > viewConfiguration.touchSlop
            }
            if (pastSlop) {
                zoom.follow(event)
                event.changes.forEach { if (it.positionChanged()) it.consume() }
            }
        } while (event.changes.any { it.pressed })
        onRelease()
    }
}

/**
 * One event of a gesture past the touch slop: two fingers, or one on a
 * zoomed picture, zoom and pan; one finger at fit drags toward closing.
 *
 * The lift of the last finger moves nothing. Compose has no centroid for it
 * (no pointer was down both before and after: `Offset.Unspecified`, NaN), and
 * fed to [ZoomState.transform] that NaN became the pan: the picture went
 * black, and stayed black, since every later target is interpolated from it
 * (`ZoomGestureTest`).
 */
internal fun ZoomState.follow(event: PointerEvent) {
    val centroid = event.calculateCentroid(useCurrent = false)
    if (!centroid.isSpecified) return
    val fingers = event.changes.count { it.pressed }
    if (fingers > 1 || zoomed) {
        transform(centroid, event.calculatePan(), event.calculateZoom())
    } else {
        drag(event.calculatePan().y)
    }
}

/** How far a swipe at fit carries the picture before letting go closes it. */
private val DISMISS_DISTANCE = 96.dp

/** A landscape "photo" for the previews: sky, sun and a dark shore. */
private fun previewPicture(): BitmapPicture {
    val bitmap = android.graphics.Bitmap.createBitmap(400, 300, android.graphics.Bitmap.Config.ARGB_8888)
    val canvas = android.graphics.Canvas(bitmap)
    canvas.drawColor(0xFF2B3A55.toInt())
    val paint = android.graphics.Paint().apply { isAntiAlias = true }
    paint.color = 0xFFE8B27A.toInt()
    canvas.drawCircle(292f, 92f, 34f, paint)
    paint.color = 0xFF2F4A3E.toInt()
    canvas.drawRect(0f, 210f, 400f, 300f, paint)
    return BitmapPicture(bitmap, sourceWidth = 4032, sourceHeight = 3024)
}

@MinPreviews
@Composable
private fun ImageViewerPreview() {
    MinPreviewSurface {
        Box(Modifier.size(360.dp, 720.dp)) {
            ImageViewerContent(
                ViewerImage(
                    MediaOrigin("Alexandra", timeMs = System.currentTimeMillis(), caption = "Evening at the lake"),
                    bytes = ByteArray(3_100_000),
                    picture = previewPicture(),
                    failed = false,
                ),
                onClose = {},
                onShare = {},
                onSave = {},
                // TASK-729: a picture that came as a file.
                onOpenOutside = {},
            )
        }
    }
}

@MinPreviews
@Composable
private fun ImageViewerFailedPreview() {
    MinPreviewSurface {
        Box(Modifier.size(360.dp, 400.dp)) {
            ImageViewerContent(
                ViewerImage(MediaOrigin("You", timeMs = 0L, caption = ""), ByteArray(48_000), picture = null, failed = true),
                onClose = {},
                onShare = {},
                onSave = {},
            )
        }
    }
}

/** Lines of a caption over the picture (TASK-719, design audit #36). */
private const val CAPTION_MAX_LINES = 4
