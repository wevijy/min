package org.min.android.ui.components

import android.graphics.BitmapFactory
import android.graphics.ImageDecoder
import android.net.Uri
import android.os.Build
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Аватар «градиент + инициал» из имени — формула совпадает с Min.html Avatar:
 * hue = (code0*37 + code1*7) % 360, s=30%, gradient hsl(h,32%) → hsl(h+25,22%)
 * под 135° (top-left → bottom-right). Инициал — первая буква/цифра, белый.
 *
 * MSGR-PROFILE: [imageUri] — локально выбранное фото профиля (content-URI).
 * Когда задано И картинка декодируется — рендерим фото (crop в круг); иначе
 * fallback на имя-дериватив (инициал+градиент). [hueOverride] перебивает hue.
 * Декод — off-main (produceState + Dispatchers.IO); при ошибке/недоступном
 * URI тихо падаем на инициал-аватар (не роняем UI).
 */
@Composable
fun Avatar(name: String, size: Dp = 40.dp, hueOverride: Int? = null, imageUri: String? = null) {
    val ctx = LocalContext.current
    // См. LINT-APP-GATE-8-ERRORS: `ProduceStateDoesNotAssignValue` не понимает
    // перегрузку `produceState` с ключами (сужено пятью руками). `imageUri` —
    // ключ по существу: без него фото не перезагрузится при смене URI.
    @Suppress("ProduceStateDoesNotAssignValue")
    val photo: ImageBitmap? by produceState<ImageBitmap?>(initialValue = null, imageUri) {
        value = imageUri?.let { raw ->
            withContext(Dispatchers.IO) {
                runCatching {
                    val uri = Uri.parse(raw)
                    val bmp = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        val src = ImageDecoder.createSource(ctx.contentResolver, uri)
                        ImageDecoder.decodeBitmap(src) { decoder, _, _ ->
                            // Софт-аллокатор: hardware-bitmap не всегда рисуется
                            // в Compose Image на всех устройствах.
                            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                        }
                    } else {
                        ctx.contentResolver.openInputStream(uri)?.use {
                            BitmapFactory.decodeStream(it)
                        }
                    }
                    bmp?.asImageBitmap()
                }.getOrNull()
            }
        }
    }

    val code0 = name.firstOrNull()?.code ?: 0
    val code1 = name.getOrNull(1)?.code ?: 0
    val hue = (hueOverride ?: ((code0 * 37 + code1 * 7) % 360)).toFloat()
    val c1 = Color.hsl(hue, 0.30f, 0.32f)
    val c2 = Color.hsl((hue + 25f) % 360f, 0.30f, 0.22f)
    val initial = name.firstOrNull { it.isLetterOrDigit() }?.uppercaseChar()?.toString() ?: "?"
    Box(
        modifier = Modifier
            .size(size)
            .clip(CircleShape)
            .background(Brush.linearGradient(listOf(c1, c2))),
        contentAlignment = Alignment.Center,
    ) {
        val bmp = photo
        if (bmp != null) {
            Image(
                bitmap = bmp,
                contentDescription = null,
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize(),
            )
        } else {
            Text(
                text = initial,
                color = Color.White,
                fontWeight = FontWeight.SemiBold,
                fontSize = (size.value * 0.42f).sp,
            )
        }
    }
}
