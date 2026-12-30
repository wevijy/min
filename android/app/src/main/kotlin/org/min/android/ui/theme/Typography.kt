// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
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
) = TextStyle(
    fontFamily = AppFontFamily,
    fontWeight = weight,
    fontSize = size.sp,
    lineHeight = line.sp,
    letterSpacing = tracking.sp,
)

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
 * TASK-719 (design audit #50): the OpenType feature for figures of one
 * width — a version, a phrase's numbers, an address read digit by digit —
 * in the app's own font, instead of a monospace one (min-ui: no "tech"
 * monospace). `TextStyle.copy(fontFeatureSettings = TabularFigures)`.
 */
const val TabularFigures = "tnum"

/**
 * TASK-815 (decided 2026-12-17): the size of message text — the body of a
 * bubble — is the one size the person sets in the app (a slider in
 * Appearance); every other text follows the phone's font size. The range
 * and the default are the slider's; the default is [MinTypography]'s
 * bodyLarge, the size messages had before.
 */
val MESSAGE_TEXT_SP_RANGE = 12..22
const val MESSAGE_TEXT_DEFAULT_SP = 15

/** Message text at [sizeSp]: bodyLarge's face, its line height in the same proportion. */
fun messageTextStyle(sizeSp: Int): TextStyle =
    MinTypography.bodyLarge.copy(fontSize = sizeSp.sp, lineHeight = (sizeSp * MESSAGE_LINE_RATIO).sp)

// bodyLarge's 21 sp line over its 15 sp size.
private const val MESSAGE_LINE_RATIO = 21f / 15f

/** The message text style [MinTheme] provides; read through [messageText]. */
val LocalMessageTextStyle = compositionLocalOf { messageTextStyle(MESSAGE_TEXT_DEFAULT_SP) }

/** TASK-815: the style of message text in a bubble, at the size the person picked. */
val MaterialTheme.messageText: TextStyle
    @Composable get() = LocalMessageTextStyle.current
