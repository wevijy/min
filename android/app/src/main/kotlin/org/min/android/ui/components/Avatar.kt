package org.min.android.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Аватар «градиент + инициал» из имени — формула совпадает с Min.html Avatar:
 * hue = (code0*37 + code1*7) % 360, s=30%, gradient hsl(h,32%) → hsl(h+25,22%)
 * под 135° (top-left → bottom-right). Инициал — первая буква/цифра, белый.
 *
 * MSGR-PROFILE: [imageUri] — локально выбранное фото профиля (content-URI).
 * Когда задано И есть image-loader — рендерим фото; иначе fallback на
 * имя-дериватив (инициал+градиент). [hueOverride] перебивает hue из имени.
 */
@Composable
fun Avatar(name: String, size: Dp = 40.dp, hueOverride: Int? = null, imageUri: String? = null) {
    // TODO image avatar needs image-loader dep — Coil/Glide НЕ в build.gradle.kts.
    // Когда добавят: при imageUri != null рендерить фото (AsyncImage(model = imageUri)).
    // Пока image-loader'а нет — imageUri игнорируется, падаем на инициал-аватар ниже.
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
        Text(
            text = initial,
            color = Color.White,
            fontWeight = FontWeight.SemiBold,
            fontSize = (size.value * 0.42f).sp,
        )
    }
}
