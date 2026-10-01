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
 * QR-показ через zxing-core (encode only, без камеры/сканера — скан камерой
 * отложен в Phase 5). Контент, напр., `min://contact?hash=…&name=…`.
 *
 * Кодирование + растеризация (640² пикселей) идут на [Dispatchers.Default], а
 * не в composition: иначе ~410k `setPixel`-JNI-вызовов блокировали main-поток
 * (jank/ANR при открытии QR-диалога). `remember(content,sizePx)` кэширует
 * результат до смены входа.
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

/** Растеризация QR одним bulk `setPixels` (1 JNI-вызов вместо width×height). */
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
