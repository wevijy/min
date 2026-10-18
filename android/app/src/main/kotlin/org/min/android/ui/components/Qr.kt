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
import androidx.compose.ui.graphics.asImageBitmap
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
 * result until the input changes.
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
        Image(bitmap = it.asImageBitmap(), contentDescription = stringResource(R.string.qr_image_cd), modifier = modifier)
    }
}

/**
 * Frames per second of an animated QR: the reader needs a few clean looks
 * at each frame. Not measured on a phone yet.
 */
const val QR_FRAME_INTERVAL_MS = 200L

/**
 * A loop of QR frames (a contact card split by `IntroQr`). All frames are
 * rasterized once, off the main thread, and then only swapped. [onShown]
 * hears the index of the frame on screen (TASK-396: the frame dots).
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
        bitmaps = withContext(Dispatchers.Default) {
            runCatching { frames.map { encodeQr(it, sizePx) } }.getOrDefault(emptyList())
        }
    }
    var shown by remember(frames) { mutableIntStateOf(0) }
    LaunchedEffect(bitmaps) {
        while (bitmaps.isNotEmpty()) {
            delay(QR_FRAME_INTERVAL_MS)
            shown = (shown + 1) % bitmaps.size
        }
    }
    LaunchedEffect(shown, bitmaps) { if (bitmaps.isNotEmpty()) onShown(shown) }
    bitmaps.getOrNull(shown)?.let {
        Image(bitmap = it.asImageBitmap(), contentDescription = stringResource(R.string.qr_image_cd), modifier = modifier)
    }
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
