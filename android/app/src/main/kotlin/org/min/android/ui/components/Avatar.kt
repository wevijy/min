// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.min.android.ImageAttachment
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Аватар «градиент + инициал» из имени — формула совпадает с Min.html Avatar:
 * hue = (code0*37 + code1*7) % 360, s=30%, gradient hsl(h,32%) → hsl(h+25,22%)
 * под 135° (top-left → bottom-right). Инициал — первая буква/цифра, белый.
 *
 * MSGR-PROFILE: [photo] — фото БАЙТАМИ (WebP; своё из `ProfileStore`, чужое
 * из `min:avatar`). Единица 16 заменила ими content-URI: грант picker'а
 * живёт до перезапуска, и фото молча превращалось в инициал. Когда байты
 * заданы и декодируются — рендерим фото (crop в круг); иначе fallback на
 * имя-дериватив (инициал+градиент). [hueOverride] перебивает hue. Декод —
 * off-main (produceState + Dispatchers.IO); битые байты ⇒ инициал.
 *
 * [color] — a free colour from the wheel; it overrides [hueOverride] and picks
 * black or white ink by contrast ([avatarLook]).
 */
@Composable
fun Avatar(
    name: String,
    size: Dp = 40.dp,
    hueOverride: Int? = null,
    photo: ByteArray? = null,
    color: AvatarColor? = null,
) {
    // См. LINT-APP-GATE-8-ERRORS: `ProduceStateDoesNotAssignValue` не понимает
    // перегрузку `produceState` с ключами (сужено пятью руками). Ключ — сами
    // байты: без него фото не перерисуется при смене аватара.
    @Suppress("ProduceStateDoesNotAssignValue")
    val bitmap: ImageBitmap? by produceState<ImageBitmap?>(initialValue = null, photo) {
        value = photo?.takeIf { it.isNotEmpty() }?.let { bytes ->
            withContext(Dispatchers.IO) {
                runCatching {
                    // `INBOUND-IMAGE-DECODE-NO-PIXEL-CAP`: аватар пира —
                    // недоверенный вход, потолок на проводе байтовый, а
                    // аллокация идёт от чисел в заголовке.
                    ImageAttachment.decodeInbound(bytes)?.asImageBitmap()
                }.getOrNull()
            }
        }
    }

    val hue = (hueOverride ?: nameHue(name)).toFloat()
    val look = color?.let { avatarLook(it) }
    val c1: Color
    val c2: Color
    if (color != null && look != null) {
        c1 = Color.hsl(color.h.toFloat(), color.s / 100f, color.l / 100f)
        c2 = Color.hsl(color.h.toFloat(), color.s / 100f, look.secondLightness / 100f)
    } else {
        c1 = Color.hsl(hue, 0.30f, 0.32f)
        c2 = Color.hsl((hue + 25f) % 360f, 0.30f, 0.22f)
    }
    val ink = if (look == null || look.whiteInk) Color.White else Color.Black
    val initial = name.firstOrNull { it.isLetterOrDigit() }?.uppercaseChar()?.toString() ?: "?"
    Box(
        modifier = Modifier
            .size(size)
            .clip(CircleShape)
            .background(Brush.linearGradient(listOf(c1, c2))),
        contentAlignment = Alignment.Center,
    ) {
        val bmp = bitmap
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
                color = ink,
                fontWeight = FontWeight.SemiBold,
                fontSize = (size.value * 0.42f).sp,
            )
        }
    }
}
