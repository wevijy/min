// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.drawable.AnimatedImageDrawable
import android.graphics.drawable.Drawable
import android.os.Handler
import android.os.Looper
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.graphics.createBitmap
import org.min.android.R
import org.min.android.media.AnimatedImage
import org.min.android.media.ImageAttachment
import org.min.android.ui.components.rememberReduceMotion
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.ViewerInk
import org.min.android.ui.theme.ViewerScrim
import kotlin.math.roundToInt

/**
 * TASK-671: what a bubble shows of a picture — a still frame, or a GIF that
 * plays. Decoded once per bubble, off the main thread, from the bytes the
 * bubble holds; a bubble that leaves the screen lets go of it.
 */
internal sealed interface BubblePicture {
    class Still(val bitmap: ImageBitmap) : BubblePicture
    class Moving(val drawable: AnimatedImageDrawable) : BubblePicture
}

/** An animation if the bytes are one, else the capped still; `null` — not a picture. */
internal fun decodeBubblePicture(bytes: ByteArray): BubblePicture? =
    AnimatedImage.decode(bytes)?.let { BubblePicture.Moving(it) }
        // `INBOUND-IMAGE-DECODE-NO-PIXEL-CAP`: the bytes arrived over the
        // network; the decoder allocates by the cap, not by the header.
        ?: ImageAttachment.decodeInbound(bytes)?.asImageBitmap()?.let { BubblePicture.Still(it) }

/**
 * A GIF in the feed, as Telegram plays it: by itself, muted, round and round,
 * with a small «GIF» in its corner. "Remove animations" leaves the first frame.
 */
@Composable
internal fun BubbleGif(drawable: AnimatedImageDrawable, modifier: Modifier = Modifier) {
    GifFrame(rememberAnimatedPainter(drawable, play = !rememberReduceMotion()), modifier)
}

/** The frame and its badge; split from [BubbleGif] so a preview can feed it a still. */
@Composable
internal fun GifFrame(painter: Painter, modifier: Modifier = Modifier) {
    Box(modifier) {
        Image(
            painter = painter,
            contentDescription = stringResource(R.string.chat_gif_attachment),
            contentScale = ContentScale.Fit,
        )
        Text(
            text = stringResource(R.string.chat_gif_badge),
            color = ViewerInk,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier
                .align(Alignment.TopStart)
                .padding(MinSpacing.s8)
                .background(ViewerScrim, MinShapes.mediaBadge)
                .padding(horizontal = MinSpacing.s4, vertical = MinSpacing.s2)
                // The picture's own description already says it is a GIF.
                .clearAndSetSemantics {},
        )
    }
}

/**
 * A painter that draws [drawable] and plays it while it is in the
 * composition and [play] holds; it stops when it leaves.
 */
@Composable
internal fun rememberAnimatedPainter(drawable: AnimatedImageDrawable, play: Boolean): Painter {
    val painter = remember(drawable) { AnimatedDrawablePainter(drawable) }
    DisposableEffect(painter, play) {
        painter.attach()
        if (play) drawable.start()
        onDispose {
            drawable.stop()
            painter.detach()
        }
    }
    return painter
}

/**
 * On a hardware canvas the render thread advances an [AnimatedImageDrawable]
 * by itself; on a software canvas the drawable asks its callback for each
 * frame, and the callback bumps a state the draw reads.
 */
private class AnimatedDrawablePainter(private val drawable: AnimatedImageDrawable) : Painter() {
    private var frame by mutableIntStateOf(0)
    private val handler = Handler(Looper.getMainLooper())
    private val callback = object : Drawable.Callback {
        override fun invalidateDrawable(who: Drawable) {
            frame++
        }

        override fun scheduleDrawable(who: Drawable, what: Runnable, `when`: Long) {
            handler.postAtTime(what, `when`)
        }

        override fun unscheduleDrawable(who: Drawable, what: Runnable) {
            handler.removeCallbacks(what)
        }
    }

    override val intrinsicSize: Size =
        Size(drawable.intrinsicWidth.toFloat(), drawable.intrinsicHeight.toFloat())

    fun attach() {
        drawable.callback = callback
    }

    fun detach() {
        drawable.callback = null
        handler.removeCallbacksAndMessages(null)
    }

    override fun DrawScope.onDraw() {
        @Suppress("UNUSED_EXPRESSION")
        frame // read, so that a new frame redraws
        drawIntoCanvas { canvas ->
            drawable.setBounds(0, 0, size.width.roundToInt(), size.height.roundToInt())
            drawable.draw(canvas.nativeCanvas)
        }
    }
}

/** A "GIF" still for the previews: the badge over a dusk frame. */
private fun previewFrame(): Painter {
    val bitmap = createBitmap(240, 180)
    val canvas = android.graphics.Canvas(bitmap)
    canvas.drawColor(0xFF2B3A55.toInt())
    val paint = android.graphics.Paint().apply { isAntiAlias = true }
    paint.color = 0xFFE8B27A.toInt()
    canvas.drawCircle(90f, 90f, 24f, paint)
    return BitmapPainter(bitmap.asImageBitmap())
}

@MinPreviews
@Composable
private fun GifFramePreview() {
    MinPreviewSurface {
        GifFrame(remember { previewFrame() }, Modifier.size(240.dp, 180.dp))
    }
}
