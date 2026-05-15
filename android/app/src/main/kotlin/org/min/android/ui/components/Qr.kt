package org.min.android.ui.components

import android.graphics.Bitmap
import androidx.compose.foundation.Image
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter

/**
 * QR-показ через zxing-core (encode only, без камеры/сканера — скан камерой
 * отложен в Phase 5). Контент, напр., `min://contact?hash=…&name=…`.
 */
@Composable
fun QrImage(content: String, sizePx: Int = 640, modifier: Modifier = Modifier) {
    val bmp = remember(content, sizePx) {
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx)
        Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888).apply {
            for (x in 0 until sizePx) {
                for (y in 0 until sizePx) {
                    setPixel(x, y, if (matrix[x, y]) 0xFF000000.toInt() else 0xFFFFFFFF.toInt())
                }
            }
        }
    }
    Image(bitmap = bmp.asImageBitmap(), contentDescription = "QR", modifier = modifier)
}
