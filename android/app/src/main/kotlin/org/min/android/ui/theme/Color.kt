// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.ui.graphics.Color

// Palette A из Min.html MIN_PALETTES.A — точные hex, не менять без
// синхронизации с дизайн-источником.
//
// UI-TELEGRAM-POLISH-V1 (решение автора 2026-09-15, полный визуальный матч):
// dark-палитра перекрашена под токены веб-прототипа `site/prototype/`
// (:root в app.css, значения по умолчанию из ACCENTS[0] в app.js — «сигнал»/
// оранжевый). Прототип **намеренно только тёмный** (сегмент «Тема» в его
// настройках отключает «Система»/«Светлая»: "в прототипе — только тёмная"),
// эталона для светлой темы не существует — light-палитра оставлена как была
// (прежний Telegram-warm teal/amber), это явное допущение, а не проверенный
// результат.

// --- light (не тронуто: у прототипа нет light-варианта для сверки) ---
val PalALightBg = Color(0xFFF7F8FA)
val PalALightSurface = Color(0xFFFFFFFF)
val PalALightSurface2 = Color(0xFFEDF0F4)
val PalALightBorder = Color(0xFFE2E6EB)
// TASK-190: control boundaries (unchecked Switch, text field). The border
// tone read 1.1..1.25:1; this is 3:1 on the page, surface and surface2.
val PalALightOutline = Color(0xFF808A95)
val PalALightPrimary = Color(0xFF2D6B6B)
val PalALightPrimaryFg = Color(0xFFFFFFFF)
val PalALightAccent = Color(0xFFB88748)
val PalALightOk = Color(0xFF3E9C58)
// TASK-190: was 0xFFB88748 (3.0:1 on the page); warn is only ever text.
val PalALightWarn = Color(0xFF8A6230)
val PalALightErr = Color(0xFFB23E3A)
val PalALightText = Color(0xFF1A2129)
val PalALightText2 = Color(0xFF5C6670)
// TASK-190: was 0xFF8B95A0 (3.04:1 on white); now AA on surface and background.
val PalALightText3 = Color(0xFF68727D)
val PalALightBubbleMe = Color(0xFFC8E0DE)
val PalALightBubbleThem = Color(0xFFEDF0F4)
// Реюз существующих light-констант для полей, которых Palette A ещё не знала
// (idle-тон, «чернила» на mine-пузыре) — вместо изобретения новых значений
// без эталона.
val PalALightIdle = PalALightPrimary
val PalALightBubbleMeInk = PalALightText
// TASK-190: time and status on the mine bubble. text2 read 4.23:1 on it.
val PalALightBubbleMeMeta = Color(0xFF4E5760)
// TASK-190: the ok tone as text and small glyphs. ok itself stays the
// swatch and fill colour; as text it read 3.44:1 on white and the
// delivered check 2.49:1 on the mine bubble.
val PalALightOkInk = Color(0xFF2B7040)
// TASK-190: "not sent" on the mine bubble. err read 4.16:1 on it.
val PalALightBubbleMeErrInk = Color(0xFFA63A36)

// --- dark: 1:1 из site/prototype/app.css :root + app.js ACCENTS[0] ---
val PalADarkBg = Color(0xFF0A0E16) // --ground
val PalADarkSurface = Color(0xFF111726) // --surface
val PalADarkSurface2 = Color(0xFF161D2E) // --surface-2
val PalADarkBorder = Color(0xFF1E2739) // --rule
// TASK-190: see PalALightOutline; --rule read 1.1..1.3:1.
val PalADarkOutline = Color(0xFF5C6884)
val PalADarkPrimary = Color(0xFFE8944A) // --signal / ACCENTS[0] «сигнал»
val PalADarkPrimaryFg = Color(0xFF17110A) // --accent-ink
val PalADarkAccent = PalADarkPrimary
val PalADarkOk = Color(0xFF7FBF8F) // --ok
val PalADarkWarn = PalADarkAccent
val PalADarkErr = Color(0xFFD0675D) // --stop (AA на --surface, 4.92:1)
val PalADarkText = Color(0xFFE8EBF2) // --text
val PalADarkText2 = Color(0xFF8792A8) // --muted
val PalADarkText3 = Color(0xFF7E88A9) // --dim
val PalADarkBubbleMe = Color(0xFF2E241E) // --bubble-me
val PalADarkBubbleThem = PalADarkSurface2 // --bubble-them: var(--surface-2)
val PalADarkBubbleMeInk = Color(0xFFF6E4D2) // --bubble-me-ink
// TASK-190: "not sent" on the mine bubble. err read 4.17:1 on it.
val PalADarkBubbleMeErrInk = Color(0xFFD4746B)
// «Покой» — идле/спокойный тон (ACCENTS[1], --idle): вкладка «Каналы» в
// ленте чатов и статус-тона, отдельные от accent/ok/error.
val PalADarkIdle = Color(0xFF6FA8B8)
// Четвёртый accent-свотч ACCENTS[3] «стоп» — ВЫБИРАЕМЫЙ вариант акцента
// (Настройки → Интерфейс → цвет), не путать с [PalADarkErr] (= --stop,
// фиксированный статус-цвет офлайна/ошибки; в прототипе это два разных
// значения).
val PalADarkStopAccent = Color(0xFFC4564E)

// IFACE-BACKING: 4 акцент-варианта (индекс 0..3) — порядок совпадает со
// свотчами AccentRow. Индекс 0 = бренд-primary (без ремапа). MinTheme
// подменяет colorScheme.primary выбранным цветом.
// Dark: порядок и значения — ACCENTS[] прототипа (сигнал/покой/ок/стоп).
val AccentChoicesLight = listOf(PalALightPrimary, PalALightAccent, PalALightOk, PalALightErr)
val AccentChoicesDark = listOf(PalADarkPrimary, PalADarkIdle, PalADarkOk, PalADarkStopAccent)

// TASK-190: ink on each accent swatch, same order. The brand ink stays on the
// swatches it fits; amber and green in light take dark text (white read
// 3.18:1 and 3.44:1), and the dark "stop" swatch takes black (--accent-ink
// reads 4.27:1 on it, black 4.79:1).
val PalADarkStopAccentInk = Color(0xFF000000)
val AccentInksLight = listOf(PalALightPrimaryFg, PalALightText, PalALightText, PalALightPrimaryFg)
val AccentInksDark = listOf(PalADarkPrimaryFg, PalADarkPrimaryFg, PalADarkPrimaryFg, PalADarkStopAccentInk)

// IFACE-BACKING: обои чата (индекс 1..2; 0 = нет, фон темы). Тонкая заливка
// ленты сообщений, не фото — privacy-first, без ресурсов в APK.
val ChatWallpaperLight = listOf(PalALightBubbleMe, PalALightSurface2)
val ChatWallpaperDark = listOf(PalADarkBubbleMe, PalADarkSurface2)
