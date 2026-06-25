package org.min.android.ui.theme

import androidx.compose.ui.graphics.Color

// Palette A («Тепло») из Min.html MIN_PALETTES.A — точные hex, не менять без
// синхронизации с дизайн-источником. Telegram-warm: teal primary + amber accent.

// --- light ---
val PalALightBg = Color(0xFFF7F8FA)
val PalALightSurface = Color(0xFFFFFFFF)
val PalALightSurface2 = Color(0xFFEDF0F4)
val PalALightBorder = Color(0xFFE2E6EB)
val PalALightPrimary = Color(0xFF2D6B6B)
val PalALightPrimaryFg = Color(0xFFFFFFFF)
val PalALightAccent = Color(0xFFB88748)
val PalALightOk = Color(0xFF3E9C58)
val PalALightWarn = Color(0xFFB88748)
val PalALightErr = Color(0xFFB23E3A)
val PalALightText = Color(0xFF1A2129)
val PalALightText2 = Color(0xFF5C6670)
val PalALightText3 = Color(0xFF8B95A0)
val PalALightBubbleMe = Color(0xFFC8E0DE)
val PalALightBubbleThem = Color(0xFFEDF0F4)

// --- dark ---
val PalADarkBg = Color(0xFF0F1419)
val PalADarkSurface = Color(0xFF1A2129)
val PalADarkSurface2 = Color(0xFF222B36)
val PalADarkBorder = Color(0xFF2A323D)
val PalADarkPrimary = Color(0xFF3D8B8B)
val PalADarkPrimaryFg = Color(0xFFE8F4F4)
val PalADarkAccent = Color(0xFFD4A574)
val PalADarkOk = Color(0xFF5FB873)
val PalADarkWarn = Color(0xFFD4A574)
val PalADarkErr = Color(0xFFC75450)
val PalADarkText = Color(0xFFE8E9EA)
val PalADarkText2 = Color(0xFF8B95A0)
val PalADarkText3 = Color(0xFF5C6670)
val PalADarkBubbleMe = Color(0xFF2C5556)
val PalADarkBubbleThem = Color(0xFF222B36)

// IFACE-BACKING: 4 акцент-варианта (индекс 0..3) — порядок совпадает со
// свотчами AccentRow (primary / accent / ok / error). Индекс 0 = бренд-primary
// (без ремапа). MinTheme подменяет colorScheme.primary выбранным цветом.
val AccentChoicesLight = listOf(PalALightPrimary, PalALightAccent, PalALightOk, PalALightErr)
val AccentChoicesDark = listOf(PalADarkPrimary, PalADarkAccent, PalADarkOk, PalADarkErr)

// IFACE-BACKING: обои чата (индекс 1..2; 0 = нет, фон темы). Тонкая заливка
// ленты сообщений, не фото — privacy-first, без ресурсов в APK.
val ChatWallpaperLight = listOf(PalALightBubbleMe, PalALightSurface2)
val ChatWallpaperDark = listOf(PalADarkBubbleMe, PalADarkSurface2)
