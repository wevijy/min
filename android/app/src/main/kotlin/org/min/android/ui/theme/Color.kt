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
//
// TASK-814 (decisions 2026-12-17): a swatch index is one hue in both themes,
// so the light brand primary is the dark one's orange, deepened for white ink;
// the former light teal stays the idle tone.

// --- light (untouched: the prototype has no light variant to compare against) ---
val PalALightBg = Color(0xFFF7F8FA)
val PalALightSurface = Color(0xFFFFFFFF)
val PalALightSurface2 = Color(0xFFEDF0F4)
val PalALightBorder = Color(0xFFE2E6EB)
// TASK-190: control boundaries (unchecked Switch, text field). The border
// tone read 1.1..1.25:1; this is 3:1 on the page, surface and surface2.
val PalALightOutline = Color(0xFF808A95)
val PalALightPrimary = Color(0xFFA25B13)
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
val PalALightBubbleThem = Color(0xFFEDF0F4)
// The idle tone was the light primary until TASK-814 moved swatch 1 to orange.
val PalALightIdle = Color(0xFF2D6B6B)
// Reuse of an existing light constant for a field Palette A did not know yet
// ("ink" on the mine bubble) — instead of inventing a value without a reference.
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
// TASK-814: was 0xFFCE6058, ΔE2000 23.4 from the orange; moved toward crimson.
val PalADarkStopAccent = Color(0xFFD65C67)
// TASK-814: swatch 2 — the idle tone (0xFF6FA8B8) bluer, ΔE2000 24.5 → 29 from the green.
val PalADarkCalmAccent = Color(0xFF5EA7C3)

// IFACE-BACKING: 4 accent variants (index 0..3) — the order matches the
// swatches in AccentRow. Index 0 = brand primary (no remap). MinTheme
// replaces colorScheme.primary with the chosen color.
// Dark: order and values — the prototype's ACCENTS[] (signal/calm/ok/stop).
// TASK-555: every light swatch is text too (tabs, links, every TextButton), so
// it reads at AA on the page and takes white ink.
// TASK-814 (decisions 2026-12-17): swatch N is one hue family in both
// themes (orange, blue, green, red), and the swatches of a theme are at least
// ΔE2000 25 apart — the light teal and green were 17.5 and read as one colour.
// `AccentPaletteTest` holds both rules.
val PalALightBlueAccent = Color(0xFF096C82)
val PalALightGreenAccent = Color(0xFF2D7341)
val PalALightRedAccent = Color(0xFFB73649)
val AccentChoicesLight = listOf(PalALightPrimary, PalALightBlueAccent, PalALightGreenAccent, PalALightRedAccent)
val AccentChoicesDark = listOf(PalADarkPrimary, PalADarkCalmAccent, PalADarkOk, PalADarkStopAccent)

// TASK-813 step 2 (design round 3, TYPE_TONES): the kinds of file on the
// storage screen — photo, video, voice, document, other — on its bar and
// its check boxes. Light ones take white ink, dark ones near-black.
val FileKindTonesLight = listOf(
    Color(0xFFA25B13),
    PalALightBlueAccent,
    PalALightGreenAccent,
    Color(0xFF5C6670),
    Color(0xFF808A95),
)
val FileKindTonesDark = listOf(
    Color(0xFFE8944A),
    Color(0xFF5EA7C3),
    PalADarkOk,
    Color(0xFF8792A8),
    Color(0xFF5C6884),
)

// TASK-190: ink on each accent swatch, same order. Since TASK-555 every light
// swatch is deep enough for white ink; the dark "stop" swatch takes black.
val PalADarkStopAccentInk = Color(0xFF000000)
val AccentInksLight = listOf(PalALightPrimaryFg, PalALightPrimaryFg, PalALightPrimaryFg, PalALightPrimaryFg)
val AccentInksDark = listOf(PalADarkPrimaryFg, PalADarkPrimaryFg, PalADarkPrimaryFg, PalADarkStopAccentInk)

// IFACE-BACKING: chat wallpaper (index 1..5; 0 = none, the theme background). A thin fill
// of the message feed, not a photo — privacy-first, no resources in the APK.
// TASK-814: the wallpapers were the two bubble colours, so one bubble merged
// with the feed. Light: mid tones (L* 51.5, warm and cool) under the lighter
// bubbles, 3:1 or more. Dark (decision 2026-12-17, "as in Telegram"):
// near-black tints under the darker bubbles — below 3:1, accepted by the user;
// the floor is in `AccentPaletteTest`. Text laid on the feed takes [feedPill].
val ChatWallpaperWarm = Color(0xFF8B7765)
val ChatWallpaperCool = Color(0xFF667E8D)
val ChatWallpaperWarmDark = Color(0xFF0B0806)
val ChatWallpaperCoolDark = Color(0xFF05080E)
// TASK-815 (decided 2026-12-17): green, lilac and pink — the same lightness
// (L* 51.5 light, 2.2 dark) and chroma, the hue turned, so each gives the
// bubbles the contrast of the warm one. `AccentPaletteTest` holds it.
val ChatWallpaperGreen = Color(0xFF6B806F)
val ChatWallpaperLilac = Color(0xFF7F778D)
val ChatWallpaperRose = Color(0xFF927377)
val ChatWallpaperGreenDark = Color(0xFF040A05)
val ChatWallpaperLilacDark = Color(0xFF09070D)
val ChatWallpaperRoseDark = Color(0xFF0E0607)
val ChatWallpaperLight = listOf(ChatWallpaperWarm, ChatWallpaperCool, ChatWallpaperGreen, ChatWallpaperLilac, ChatWallpaperRose)
val ChatWallpaperDark = listOf(
    ChatWallpaperWarmDark,
    ChatWallpaperCoolDark,
    ChatWallpaperGreenDark,
    ChatWallpaperLilacDark,
    ChatWallpaperRoseDark,
)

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
// TASK-402: the crop screen of the profile photo — the picture outside the
// circle under a black veil, and the circle's rim (design round 3, `.crop .mask`).
val ViewerCropVeil = Color(0x9E000000) // rgba(0,0,0,.62)
val ViewerCropRim = Color(0xD9FFFFFF) // rgba(255,255,255,.85)

// The avatar colour sheet's "auto" swatch: the prototype's `.swatch--auto` gradient.
val AutoSwatchStart = Color(0xFF35566B)
val AutoSwatchEnd = Color(0xFF1D2B3A)
