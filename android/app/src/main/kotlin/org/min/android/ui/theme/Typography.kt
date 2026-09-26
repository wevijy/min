// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/**
 * Делиберативная типографика (Шаг 5 UI-polish, Telegram-референс).
 *
 * Принцип (typography-гайд, goal п.6): ОДИН шрифт на весь проект + размеры/
 * line-height/weight заданы вручную и централизованно, не ad-hoc по экранам.
 * До этого `Typography()` был пуст → 12 разных `fontSize=` в 60+ местах.
 *
 * Шрифт: системный (на Android — Roboto), что **совпадает с Telegram**
 * (Telegram Android использует Roboto). [AppFontFamily] — единственная точка
 * смены: бандл кастомного шрифта = 1 строка здесь, без правок экранов.
 *
 * Слоты — идиоматика Material3 (`MaterialTheme.typography.<slot>`); экраны
 * переводятся на `style = MaterialTheme.typography.X` (задача UI-TYPO,
 * пофайлово). letterSpacing консервативно (0; лёгкий минус
 * только на крупных) — без over-tuning (goal: не «оптимизации ради оптимизаций»).
 */
val AppFontFamily: FontFamily = FontFamily.Default

private fun s(
    size: Int,
    line: Int,
    weight: FontWeight = FontWeight.Normal,
    tracking: Double = 0.0,
    scale: Float = 1f,
) = TextStyle(
    fontFamily = AppFontFamily,
    fontWeight = weight,
    fontSize = (size * scale).sp,
    lineHeight = (line * scale).sp,
    letterSpacing = tracking.sp,
)

/**
 * IFACE-BACKING: типографика с user-множителем размера (S=0.85, M=1.0,
 * L=1.15 из [org.min.android.InterfaceStore.textScale]). Все размеры/
 * line-height масштабируются одним коэффициентом — централизованно, без
 * правок экранов. `scale == 1f` отдаёт идентичный [MinTypography].
 */
fun scaledTypography(scale: Float): Typography {
    if (scale == 1f) return MinTypography
    return Typography(
        displaySmall = s(26, 32, FontWeight.SemiBold, -0.4, scale),
        headlineSmall = s(22, 28, FontWeight.SemiBold, -0.2, scale),
        titleLarge = s(17, 22, FontWeight.SemiBold, scale = scale),
        titleMedium = s(15, 20, FontWeight.SemiBold, scale = scale),
        bodyLarge = s(15, 21, FontWeight.Normal, scale = scale),
        bodyMedium = s(14, 20, FontWeight.Normal, scale = scale),
        bodySmall = s(13, 18, FontWeight.Normal, scale = scale),
        labelLarge = s(15, 20, FontWeight.Medium, scale = scale),
        labelMedium = s(12, 16, FontWeight.Medium, scale = scale),
        labelSmall = s(11, 14, FontWeight.Medium, scale = scale),
    )
}

val MinTypography = Typography(
    // Крупные заголовки экранов ("Чаты", онбординг-тег).
    displaySmall = s(26, 32, FontWeight.SemiBold, -0.4),
    // Секционные заголовки (идентичность готова, имя identity).
    headlineSmall = s(22, 28, FontWeight.SemiBold, -0.2),
    // Тайтлы app-bar (хедер чата/экранов).
    titleLarge = s(17, 22, FontWeight.SemiBold),
    // Имена в списках (имя чата).
    titleMedium = s(15, 20, FontWeight.SemiBold),
    // Текст сообщения в пузыре, поля ввода (Telegram-ward +0.5 к прежним 14.5).
    bodyLarge = s(15, 21, FontWeight.Normal),
    // Основной текст (онбординг-питч, body-копия).
    bodyMedium = s(14, 20, FontWeight.Normal),
    // Вторичный текст (превью последнего сообщения, время в чате).
    bodySmall = s(13, 18, FontWeight.Normal),
    // Pill-кнопки.
    labelLarge = s(15, 20, FontWeight.Medium),
    // Подзаголовки ("via wifi").
    labelMedium = s(12, 16, FontWeight.Medium),
    // Таб-лейблы, бейджи, время в пузыре.
    labelSmall = s(11, 14, FontWeight.Medium),
)
