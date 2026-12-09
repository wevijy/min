// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Shapes
import androidx.compose.ui.unit.dp

/**
 * TASK-186: corner shapes of Min. Call sites take a role from here, never a
 * `RoundedCornerShape(…)` of their own; a new role is added here first.
 *
 * Values come from `site/prototype/app.css` (the selector is named on each
 * role). Where the app had already settled on a value that differs from the
 * prototype, the app's value is kept so that introducing the token changes
 * no pixel; the difference is noted on the role.
 */
object MinShapes {
    /** Sheet drag handle and the 3 dp reply bars (`.sheet-handle`, `.reply-compose .bar`). */
    val bar = RoundedCornerShape(2.dp)

    /** TASK-667: the thumbnail or icon tile in a reply's quote, small as Telegram's. */
    val quoteThumb = RoundedCornerShape(4.dp)

    /** Underline of the selected chat folder (`.folder-tab::after`). */
    val folderIndicator = RoundedCornerShape(topStart = 3.dp, topEnd = 3.dp)

    /** A row of a sheet's option list (`.menu-item`). */
    val menuItem = RoundedCornerShape(6.dp)

    /** One button of a segmented control, one chat folder tab (`.segment-btn`). */
    val segmentButton = RoundedCornerShape(8.dp)

    /** Unread count on a chat folder tab (`.folder-count`). */
    val folderCount = RoundedCornerShape(9.dp)

    /** Track of a segmented control (`.segment`). */
    val segment = RoundedCornerShape(10.dp)

    /** 40 dp icon tile at the start of a settings row (`.row-tile`). */
    val rowTile = RoundedCornerShape(10.dp)

    /** Chip inside a bubble: reaction, file, voice (`.reaction`). */
    val inBubbleChip = RoundedCornerShape(10.dp)

    /** Secondary full-width button in a card (`.field`). */
    val fieldButton = RoundedCornerShape(10.dp)

    /** Network status chip in the chat list header (`.status-chip`). */
    val statusChip = RoundedCornerShape(11.dp)

    /** Square avatar of a group or channel (`.avatar--tile`). */
    val avatarTile = RoundedCornerShape(12.dp)

    /** Photo inside a bubble (`.photo-thumb`). */
    val media = RoundedCornerShape(12.dp)

    /** TASK-674: the bar of space files take in "Data and storage" (design page 5.1, 4 px). */
    val storageBar = RoundedCornerShape(4.dp)

    /** TASK-671: the «GIF» label over a picture in a bubble; no prototype selector. */
    val mediaBadge = RoundedCornerShape(6.dp)

    /** TASK-663: the frame over the player's seek bar while the thumb is dragged; no prototype selector. */
    val seekFrame = RoundedCornerShape(8.dp)

    /**
     * Flat message card: a channel post and a group message
     * (`.msg--post .bubble`; group messages use it too instead of `.bubble`).
     */
    val post = RoundedCornerShape(12.dp)

    /** Outlined compact action in a list row (`.icon-btn`). */
    val outlinedAction = RoundedCornerShape(12.dp)

    /** The date separator pill (`.date-pill`). */
    val toggle = RoundedCornerShape(13.dp)

    /** Pill and dialog buttons (`.pill-btn`, `.btn-primary`, `.btn-ghost.btn-wide`). */
    val button = RoundedCornerShape(14.dp)

    /** Grouped card: settings group, onboarding option, verify code (`.card`, `.settings-group`). */
    val card = RoundedCornerShape(14.dp)

    /** Active-tab pill under the tab bar icon (`.tab-pill`). */
    val tabPill = RoundedCornerShape(14.dp)

    /** Gradient track of the lightness slider (`.light-slider`, 14 px of its 14/24 px). */
    val sliderTrack = RoundedCornerShape(14.dp)

    /** Wi-Fi / Bluetooth card on Nearby (`.transport-card`). */
    val transportCard = RoundedCornerShape(16.dp)

    /** Floating action button (`.fab`). */
    val fab = RoundedCornerShape(18.dp)

    /** Contact card QR and the scanner viewfinder (TASK-396/397, artboards `Card`, `Scan`: 28 px). */
    val qrCard = RoundedCornerShape(28.dp)

    /** Status strip at the top of Nearby (`.hero-strip`). */
    val heroStrip = RoundedCornerShape(18.dp)

    /** Dialog window. The prototype has no dialog; it takes the sheet's 20 px. */
    val dialog = RoundedCornerShape(20.dp)

    /** Modal bottom sheet, top corners only (`.sheet`). */
    val sheet = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp)

    /** Text field inside the composer and the search bar. */
    val inputField = RoundedCornerShape(20.dp)

    /** Floating bottom tab bar (`.tab-bar`). */
    val tabBar = RoundedCornerShape(24.dp)

    /** Floating message composer (`.input-bar`). */
    val inputBar = RoundedCornerShape(26.dp)

    /**
     * Chat bubbles (`.bubble`, `--bubble-r` 16 px). The tail corner is 6 dp
     * where the prototype has `--bubble-tail-r` 5 px; the app's 6 is kept.
     */
    val bubbleMine = RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp, bottomEnd = 6.dp, bottomStart = 16.dp)

    /** See [bubbleMine]; the tail is on the other side. */
    val bubbleTheirs = RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp, bottomEnd = 16.dp, bottomStart = 6.dp)
}

/**
 * Shapes the stock Material 3 components read (menus, text fields, cards,
 * dialogs). These are Material's own default values, set here on purpose:
 * Min's controls take [MinShapes], and moving a stock component onto the
 * prototype's radii is a visible change of its own, not part of a token.
 */
val MinMaterialShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(28.dp),
)
