// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.keepScreenOn
import androidx.compose.ui.res.stringResource
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.min.android.R

/**
 * QR display via zxing-core (encode only, without a camera/scanner — scanning by the camera
 * is deferred to Phase 5). The content, e.g., `min://contact?hash=…&name=…`.
 *
 * Encoding + rasterization (640² pixels) run on [Dispatchers.Default], and
 * not in the composition: otherwise ~410k `setPixel` JNI calls would block the main thread
 * (jank/ANR when the QR dialog opens). `remember(content,sizePx)` caches the
 * result until the input changes. The screen stays on while the code is shown (TASK-884).
 */
@Composable
fun QrImage(content: String, modifier: Modifier = Modifier, sizePx: Int = 640) {
    var bmp by remember(content, sizePx) { mutableStateOf<Bitmap?>(null) }
    LaunchedEffect(content, sizePx) {
        bmp = withContext(Dispatchers.Default) {
            runCatching { encodeQr(content, sizePx) }.getOrNull()
        }
    }
    bmp?.let {
        Image(bitmap = it.asImageBitmap(), contentDescription = stringResource(R.string.qr_image_cd), modifier = modifier.keepScreenOn())
    }
}

/**
 * Frames per second of an animated QR: the reader needs a few clean looks
 * at each frame. Not measured on a phone yet.
 */
const val QR_FRAME_INTERVAL_MS = 200L

/**
 * A loop of QR frames (a contact card split by `IntroQr`), in the branded
 * look of TASK-397 ([brandedQrPixels], level M). Each frame is rasterized
 * once, off the main thread, and joins the loop as soon as it is ready, so
 * the first frame shows without waiting for all 17. All frames share one
 * QR version and one raster side, at most [sizePx] ([qrLoopShape]). RGB_565: the raster has
 * no alpha, and 17 frames at 640 px cost half of ARGB_8888 (~14 MB, what 8
 * plain frames cost before). [onShown] hears the index of the frame on
 * screen (TASK-396: the frame dots). The screen stays on while the loop is shown (TASK-884).
 */
@Composable
fun AnimatedQr(
    frames: List<String>,
    modifier: Modifier = Modifier,
    sizePx: Int = 640,
    onShown: (Int) -> Unit = {},
) {
    var bitmaps by remember(frames, sizePx) { mutableStateOf<List<Bitmap>>(emptyList()) }
    LaunchedEffect(frames, sizePx) {
        val shape = withContext(Dispatchers.Default) {
            runCatching { qrLoopShape(frames, sizePx) }.getOrNull()
        } ?: return@LaunchedEffect
        for (frame in frames) {
            val bitmap = withContext(Dispatchers.Default) {
                runCatching { brandedQrBitmap(frame, shape) }.getOrNull()
            } ?: return@LaunchedEffect
            bitmaps = bitmaps + bitmap
        }
    }
    var shown by remember(frames) { mutableIntStateOf(0) }
    // One ticker per loop. Keyed on the bitmaps, it restarted with its delay
    // each time a frame joined (TASK-414).
    LaunchedEffect(frames, sizePx) {
        while (true) {
            delay(QR_FRAME_INTERVAL_MS)
            if (bitmaps.isNotEmpty()) shown = nextQrFrame(shown, bitmaps.size, frames.size)
        }
    }
    LaunchedEffect(shown, bitmaps) { if (bitmaps.isNotEmpty()) onShown(shown) }
    bitmaps.getOrNull(shown)?.let {
        Image(
            bitmap = it.asImageBitmap(),
            contentDescription = stringResource(R.string.qr_image_cd),
            modifier = modifier.keepScreenOn(),
            // Nearest pixel: a smoothed upscale blurs the module edges.
            filterQuality = FilterQuality.None,
        )
    }
}

/**
 * The frame after [shown] in a loop of [total] frames of which the first
 * [ready] are rasterized. The loop goes round in order; a frame not ready
 * yet holds the current one rather than replaying the start, which the
 * reader already has (TASK-414).
 */
internal fun nextQrFrame(shown: Int, ready: Int, total: Int): Int {
    val next = (shown + 1) % total
    return if (next < ready) next else shown
}

/** Rasterization of the QR with one bulk `setPixels` (1 JNI call instead of width×height). */
private fun encodeQr(content: String, sizePx: Int): Bitmap {
    val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx)
    val pixels = IntArray(sizePx * sizePx)
    for (y in 0 until sizePx) {
        val row = y * sizePx
        for (x in 0 until sizePx) {
            pixels[row + x] = if (matrix[x, y]) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        }
    }
    return Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888).apply {
        setPixels(pixels, 0, sizePx, 0, 0, sizePx, sizePx)
    }
}

private fun brandedQrBitmap(content: String, shape: QrLoopShape): Bitmap {
    val side = shape.sidePx
    return Bitmap.createBitmap(side, side, Bitmap.Config.RGB_565).apply {
        // TASK-524: read back with the scanner's reader, another mask if it fails.
        setPixels(readableFramePixels(content, shape), 0, side, 0, 0, side, side)
    }
}
