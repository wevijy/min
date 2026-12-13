// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/**
 * Deliberate typography (Step 5 UI polish, Telegram reference).
 *
 * Principle (typography guide, goal item 6): ONE font for the whole project, with sizes/
 * line-height/weight set by hand and centrally, not ad hoc per screen.
 * Before this, `Typography()` was empty → 12 different `fontSize=` values in 60+ places.
 *
 * Font: the system one (Roboto on Android), which **matches Telegram**
 * (Telegram Android uses Roboto). [AppFontFamily] is the single point of
 * change: bundling a custom font = 1 line here, without touching the screens.
 *
 * Slots are Material3 idiom (`MaterialTheme.typography.<slot>`); screens
 * are moved to `style = MaterialTheme.typography.X` (task UI-TYPO, file by file).
 * letterSpacing is conservative (0; a slight minus only on large sizes)
 * — no over-tuning (goal: no "optimisation for its own sake").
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
 * IFACE-BACKING: typography with the user size multiplier (S=0.85, M=1.0,
 * L=1.15 from [org.min.android.store.InterfaceStore.textScale]). All sizes/
 * line-heights scale by one coefficient — centrally, without
 * touching the screens. `scale == 1f` returns an identical [MinTypography].
 */
fun scaledTypography(scale: Float): Typography {
    if (scale == 1f) return MinTypography
    return Typography(
        displaySmall = s(26, 32, FontWeight.SemiBold, -0.4, scale),
        headlineSmall = s(22, 28, FontWeight.SemiBold, -0.2, scale),
        titleLarge = s(17, 22, FontWeight.SemiBold, scale = scale),
        titleMedium = s(15, 20, FontWeight.SemiBold, scale = scale),
        titleSmall = s(14, 20, FontWeight.SemiBold, scale = scale),
        bodyLarge = s(15, 21, FontWeight.Normal, scale = scale),
        bodyMedium = s(14, 20, FontWeight.Normal, scale = scale),
        bodySmall = s(13, 18, FontWeight.Normal, scale = scale),
        labelLarge = s(15, 20, FontWeight.Medium, scale = scale),
        labelMedium = s(12, 16, FontWeight.Medium, scale = scale),
        labelSmall = s(11, 14, FontWeight.Medium, scale = scale),
    )
}

val MinTypography = Typography(
    // Large screen titles ("Chats", the onboarding tag).
    displaySmall = s(26, 32, FontWeight.SemiBold, -0.4),
    // Section headers (identity is ready, the identity name).
    headlineSmall = s(22, 28, FontWeight.SemiBold, -0.2),
    // App-bar titles (chat/screen header).
    titleLarge = s(17, 22, FontWeight.SemiBold),
    // Names in lists (chat name).
    titleMedium = s(15, 20, FontWeight.SemiBold),
    // Card and banner titles (the ignored-config banner).
    titleSmall = s(14, 20, FontWeight.SemiBold),
    // Message text in the bubble, input fields (Telegram-ward +0.5 over the former 14.5).
    bodyLarge = s(15, 21, FontWeight.Normal),
    // Body text (onboarding pitch, body copy).
    bodyMedium = s(14, 20, FontWeight.Normal),
    // Secondary text (last-message preview, time in the chat).
    bodySmall = s(13, 18, FontWeight.Normal),
    // Pill buttons.
    labelLarge = s(15, 20, FontWeight.Medium),
    // Subtitles ("via wifi").
    labelMedium = s(12, 16, FontWeight.Medium),
    // Tab labels, badges, time in the bubble.
    labelSmall = s(11, 14, FontWeight.Medium),
)

/**
 * TASK-719 (design audit №50): the OpenType feature for figures of one
 * width — a version, a phrase's numbers, an address read digit by digit —
 * in the app's own font, instead of a monospace one (min-ui: no "tech"
 * monospace). `TextStyle.copy(fontFeatureSettings = TabularFigures)`.
 */
const val TabularFigures = "tnum"
