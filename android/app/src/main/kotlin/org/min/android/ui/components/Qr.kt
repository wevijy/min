// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.res.stringResource
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import kotlinx.coroutines.Dispatchers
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
