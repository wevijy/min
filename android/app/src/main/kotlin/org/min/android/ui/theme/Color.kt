// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.ui.graphics.Color

// Palette A from Min.html MIN_PALETTES.A — exact hex values, do not change without
// syncing with the design source.
//
// UI-TELEGRAM-POLISH-V1 (decision 2026-09-15, full visual match):
// the dark palette was recolored to the tokens of the web prototype `site/prototype/`
// (:root in app.css; default values from ACCENTS[0] in app.js — "signal"/
// orange). The prototype is **deliberately dark only** (the "Theme" segment in its
// settings disables "System"/"Light": "in the prototype: dark only"),
// so there is no reference for the light theme; the light palette was left as it was
// (the former Telegram-warm teal/amber). This is an explicit assumption, not a verified
// result.

// --- light (untouched: the prototype has no light variant to compare against) ---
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
// Reuse of existing light constants for fields that Palette A did not know yet
// (idle tone, "ink" on the mine bubble) — instead of inventing new values
// without a reference.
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

// --- dark: 1:1 from site/prototype/app.css :root + app.js ACCENTS[0] ---
val PalADarkBg = Color(0xFF0A0E16) // --ground
val PalADarkSurface = Color(0xFF111726) // --surface
val PalADarkSurface2 = Color(0xFF161D2E) // --surface-2
val PalADarkBorder = Color(0xFF1E2739) // --rule
// TASK-190: see PalALightOutline; --rule read 1.1..1.3:1.
val PalADarkOutline = Color(0xFF5C6884)
val PalADarkPrimary = Color(0xFFE8944A) // --signal / ACCENTS[0] "signal"
val PalADarkPrimaryFg = Color(0xFF17110A) // --accent-ink
val PalADarkAccent = PalADarkPrimary
val PalADarkOk = Color(0xFF7FBF8F) // --ok
val PalADarkWarn = PalADarkAccent
val PalADarkErr = Color(0xFFD0675D) // --stop (AA on --surface, 4.92:1)
val PalADarkText = Color(0xFFE8EBF2) // --text
val PalADarkText2 = Color(0xFF8792A8) // --muted
val PalADarkText3 = Color(0xFF7E88A9) // --dim
val PalADarkBubbleMe = Color(0xFF2E241E) // --bubble-me
val PalADarkBubbleThem = PalADarkSurface2 // --bubble-them: var(--surface-2)
val PalADarkBubbleMeInk = Color(0xFFF6E4D2) // --bubble-me-ink
// TASK-190: "not sent" on the mine bubble. err read 4.17:1 on it.
val PalADarkBubbleMeErrInk = Color(0xFFD4746B)
// "Calm" — idle/calm tone (ACCENTS[1], --idle): the "Channels" tab in
// the chat list and status tones, separate from accent/ok/error.
val PalADarkIdle = Color(0xFF6FA8B8)
// The fourth accent swatch ACCENTS[3] "stop" is a SELECTABLE accent variant
// (Settings → Interface → color), not to be confused with [PalADarkErr] (= --stop,
// the fixed status color of offline/error; in the prototype these are two different
// values).
// TASK-555: was 0xFFC4564E (4.08:1 on --surface as text); now AA on ground and surface.
val PalADarkStopAccent = Color(0xFFCE6058)

// IFACE-BACKING: 4 accent variants (index 0..3) — the order matches the
// swatches in AccentRow. Index 0 = brand primary (no remap). MinTheme
// replaces colorScheme.primary with the chosen color.
// Dark: order and values — the prototype's ACCENTS[] (signal/calm/ok/stop).
// TASK-555: the amber and green swatches are text too (tabs, links, every
// TextButton), and at 0xFFB88748 / 0xFF3E9C58 they read 3.0:1 / 3.24:1 on the
// page. Their deeper tones read 5.11:1 / 5.66:1 and take white ink.
val PalALightAmberAccent = Color(0xFF8A6230)
val PalALightGreenAccent = Color(0xFF2B7040)
val AccentChoicesLight = listOf(PalALightPrimary, PalALightAmberAccent, PalALightGreenAccent, PalALightErr)
val AccentChoicesDark = listOf(PalADarkPrimary, PalADarkIdle, PalADarkOk, PalADarkStopAccent)

// TASK-190: ink on each accent swatch, same order. Since TASK-555 every light
// swatch is deep enough for white ink; the dark "stop" swatch takes black.
val PalADarkStopAccentInk = Color(0xFF000000)
val AccentInksLight = listOf(PalALightPrimaryFg, PalALightPrimaryFg, PalALightPrimaryFg, PalALightPrimaryFg)
val AccentInksDark = listOf(PalADarkPrimaryFg, PalADarkPrimaryFg, PalADarkPrimaryFg, PalADarkStopAccentInk)

// IFACE-BACKING: chat wallpaper (index 1..2; 0 = none, the theme background). A thin fill
// of the message feed, not a photo — privacy-first, no resources in the APK.
val ChatWallpaperLight = listOf(PalALightBubbleMe, PalALightSurface2)
val ChatWallpaperDark = listOf(PalADarkBubbleMe, PalADarkSurface2)

// TASK-396/397: the contact-card QR (artboard `Card`). The same in both
// themes on purpose: the reader's camera needs this contrast whatever theme
// the shower runs, and the card is a brand mark rather than a surface.
val QrPaper = PalADarkBubbleMeInk // #F6E4D2
val QrInk = PalADarkPrimaryFg // #17110A
val QrFinder = Color(0xFF7A3F12)
val QrLogoGround = PalADarkBg // #0A0E16
val QrLogoMark = PalADarkText // #E8EBF2
val QrLogoAccent = PalADarkPrimary // #E8944A, the brand tone, not the picked accent

// TASK-396: the scanner viewfinder before the camera starts (artboard `Scan`).
val ViewfinderGround = Color(0xFF05070C)

// TASK-415: the full-screen image viewer and video player (artboards
// `ImageViewer`, `VideoPlayer`). Dark in both themes: a picture is judged
// against black, as in every gallery.
val ViewerGround = Color(0xFF000000)
val ViewerScrim = Color(0x8C000000) // rgba(0,0,0,.55) under the panels
val ViewerInk = PalADarkText // #E8EBF2
val ViewerInk2 = Color(0xFFB4BCCC)
val ViewerTrack = Color(0x40FFFFFF) // the unplayed part of the seek bar
val ViewerPlayGround = Color(0x9E0A0E16) // the big play button, --ground at .62
val ViewerPlayRim = Color(0x2EFFFFFF)

// The avatar colour sheet's "auto" swatch: the prototype's `.swatch--auto` gradient.
val AutoSwatchStart = Color(0xFF35566B)
val AutoSwatchEnd = Color(0xFF1D2B3A)
