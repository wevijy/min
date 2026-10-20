// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.graphics.vector.PathBuilder
import androidx.compose.ui.unit.dp

/**
 * Line icons of the app in the style of Min.html Icon (viewBox 24, stroke 1.7,
 * round). The base stroke is black — recoloured via `Icon(tint = …)`
 * (ColorFilter.tint). A new icon is added here, not drawn in place.
 */
object MinIcons {

    private fun stroke(
        iconName: String,
        strokeWidth: Float = 1.7f,
        body: PathBuilder.() -> Unit,
    ): ImageVector =
        ImageVector.Builder(
            name = iconName,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = strokeWidth,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
                pathBuilder = body,
            )
        }.build()

    /** A solid glyph (the voice button of TASK-415): filled, recoloured by `tint` as well. */
    private fun solid(iconName: String, body: PathBuilder.() -> Unit): ImageVector =
        ImageVector.Builder(
            name = iconName,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(fill = SolidColor(Color.Black), pathBuilder = body)
        }.build()

    val Back: ImageVector = stroke("back") {
        moveTo(15f, 6f); lineTo(9f, 12f); lineTo(15f, 18f)
    }

    val Qr: ImageVector = stroke("qr") {
        // three "finder" squares
        moveTo(3f, 3f); lineTo(10f, 3f); lineTo(10f, 10f); lineTo(3f, 10f); close()
        moveTo(14f, 3f); lineTo(21f, 3f); lineTo(21f, 10f); lineTo(14f, 10f); close()
        moveTo(3f, 14f); lineTo(10f, 14f); lineTo(10f, 21f); lineTo(3f, 21f); close()
        // data (simplified)
        moveTo(14f, 14f); lineTo(17f, 14f); lineTo(17f, 17f); lineTo(14f, 17f); close()
        moveTo(20f, 14f); lineTo(21f, 14f)
        moveTo(14f, 20f); lineTo(17f, 20f)
        moveTo(20f, 17f); lineTo(20f, 21f)
    }

    val Eye: ImageVector = stroke("eye") {
        moveTo(2f, 12f)
        curveTo(5f, 7f, 8.5f, 5f, 12f, 5f)
        curveTo(15.5f, 5f, 19f, 7f, 22f, 12f)
        curveTo(19f, 17f, 15.5f, 19f, 12f, 19f)
        curveTo(8.5f, 19f, 5f, 17f, 2f, 12f)
        close()
        // pupil r≈3
        moveTo(15f, 12f)
        arcToRelative(3f, 3f, 0f, true, false, -6f, 0f)
        arcToRelative(3f, 3f, 0f, true, false, 6f, 0f)
    }

    val Copy: ImageVector = stroke("copy") {
        moveTo(8f, 8f); lineTo(20f, 8f); lineTo(20f, 20f); lineTo(8f, 20f); close()
        moveTo(16f, 8f); lineTo(16f, 5f); lineTo(5f, 5f); lineTo(5f, 16f); lineTo(8f, 16f)
    }

    val Chat: ImageVector = stroke("chat") {
        moveTo(21f, 15f)
        arcToRelative(2f, 2f, 0f, false, true, -2f, 2f)
        horizontalLineTo(7f); lineToRelative(-4f, 4f)
        verticalLineTo(5f)
        arcToRelative(2f, 2f, 0f, false, true, 2f, -2f)
        horizontalLineToRelative(14f)
        arcToRelative(2f, 2f, 0f, false, true, 2f, 2f)
        close()
    }

    val Nearby: ImageVector = stroke("nearby") {
        moveTo(5f, 12f); arcToRelative(7f, 7f, 0f, false, true, 14f, 0f)
        moveTo(8.5f, 12f); arcToRelative(3.5f, 3.5f, 0f, false, true, 7f, 0f)
        moveTo(13.3f, 12f)
        arcToRelative(1.3f, 1.3f, 0f, true, true, -2.6f, 0f)
        arcToRelative(1.3f, 1.3f, 0f, true, true, 2.6f, 0f)
    }

    val Settings: ImageVector = stroke("settings") {
        moveTo(15f, 12f)
        arcToRelative(3f, 3f, 0f, true, true, -6f, 0f)
        arcToRelative(3f, 3f, 0f, true, true, 6f, 0f)
        moveTo(17f, 12f); lineTo(20f, 12f)
        moveTo(7f, 12f); lineTo(4f, 12f)
        moveTo(12f, 7f); lineTo(12f, 4f)
        moveTo(12f, 17f); lineTo(12f, 20f)
        moveTo(15.5f, 8.5f); lineTo(17.7f, 6.3f)
        moveTo(8.5f, 8.5f); lineTo(6.3f, 6.3f)
        moveTo(15.5f, 15.5f); lineTo(17.7f, 17.7f)
        moveTo(8.5f, 15.5f); lineTo(6.3f, 17.7f)
    }

    val Search: ImageVector = stroke("search") {
        moveTo(18f, 11f)
        arcToRelative(7f, 7f, 0f, true, true, -14f, 0f)
        arcToRelative(7f, 7f, 0f, true, true, 14f, 0f)
        moveTo(21f, 21f); lineToRelative(-4.3f, -4.3f)
    }

    val User: ImageVector = stroke("user") {
        moveTo(16f, 8f)
        arcToRelative(4f, 4f, 0f, true, true, -8f, 0f)
        arcToRelative(4f, 4f, 0f, true, true, 8f, 0f)
        moveTo(4f, 21f); arcToRelative(8f, 8f, 0f, false, true, 16f, 0f)
    }

    val Sliders: ImageVector = stroke("sliders") {
        moveTo(4f, 6f); horizontalLineToRelative(11f); moveTo(19f, 6f); horizontalLineToRelative(1f)
        moveTo(4f, 12f); horizontalLineToRelative(5f); moveTo(13f, 12f); horizontalLineToRelative(7f)
        moveTo(4f, 18f); horizontalLineToRelative(11f); moveTo(19f, 18f); horizontalLineToRelative(1f)
        moveTo(19f, 6f); arcToRelative(2f, 2f, 0f, true, true, -4f, 0f); arcToRelative(2f, 2f, 0f, true, true, 4f, 0f)
        moveTo(13f, 12f); arcToRelative(2f, 2f, 0f, true, true, -4f, 0f); arcToRelative(2f, 2f, 0f, true, true, 4f, 0f)
        moveTo(19f, 18f); arcToRelative(2f, 2f, 0f, true, true, -4f, 0f); arcToRelative(2f, 2f, 0f, true, true, 4f, 0f)
    }

    val Shield: ImageVector = stroke("shield") {
        moveTo(12f, 3f); lineToRelative(8f, 3f); verticalLineToRelative(6f)
        curveToRelative(0f, 5f, -3.5f, 8f, -8f, 9f)
        curveToRelative(-4.5f, -1f, -8f, -4f, -8f, -9f)
        verticalLineTo(6f); close()
    }

    val Lock: ImageVector = stroke("lock") {
        // padlock: body (a rectangle 5..19 wide, 10..21 high)
        moveTo(5f, 10f); horizontalLineToRelative(14f); verticalLineToRelative(11f)
        horizontalLineToRelative(-14f); close()
        // shackle (semi-arc on top)
        moveTo(8f, 10f); verticalLineTo(7f)
        arcToRelative(4f, 4f, 0f, true, true, 8f, 0f)
        verticalLineTo(10f)
    }

    val Info: ImageVector = stroke("info") {
        moveTo(21f, 12f)
        arcToRelative(9f, 9f, 0f, true, true, -18f, 0f)
        arcToRelative(9f, 9f, 0f, true, true, 18f, 0f)
        moveTo(12f, 8f); horizontalLineToRelative(0.01f)
        moveTo(11f, 12f); horizontalLineToRelative(1f); verticalLineToRelative(5f); horizontalLineToRelative(1f)
    }

    val Chevron: ImageVector = stroke("chevron") {
        moveTo(9f, 6f); lineTo(15f, 12f); lineTo(9f, 18f)
    }

    val Wifi: ImageVector = stroke("wifi") {
        moveTo(5f, 12.5f); arcToRelative(10f, 10f, 0f, false, true, 14f, 0f)
        moveTo(8.5f, 16f); arcToRelative(5f, 5f, 0f, false, true, 7f, 0f)
        moveTo(12.8f, 19.5f)
        arcToRelative(0.8f, 0.8f, 0f, true, true, -1.6f, 0f)
        arcToRelative(0.8f, 0.8f, 0f, true, true, 1.6f, 0f)
    }

    val Bluetooth: ImageVector = stroke("bluetooth") {
        moveTo(7f, 7f); lineTo(17f, 17f); lineTo(12f, 22f)
        verticalLineTo(2f); lineTo(17f, 7f); lineTo(7f, 17f)
    }

    val Globe: ImageVector = stroke("globe") {
        moveTo(21f, 12f)
        arcToRelative(9f, 9f, 0f, true, true, -18f, 0f)
        arcToRelative(9f, 9f, 0f, true, true, 18f, 0f)
        moveTo(3f, 12f); horizontalLineToRelative(18f)
        moveTo(12f, 3f)
        arcToRelative(14f, 14f, 0f, false, true, 0f, 18f)
        arcToRelative(14f, 14f, 0f, false, true, 0f, -18f)
        close()
    }

    val Send: ImageVector = stroke("send") {
        moveTo(22f, 2f); lineTo(11f, 13f)
        moveTo(22f, 2f); lineTo(15f, 22f); lineTo(11f, 13f); lineTo(2f, 9f); close()
    }

    val Paperclip: ImageVector = stroke("paperclip") {
        moveTo(21f, 12.5f)
        lineToRelative(-9f, 9f)
        arcToRelative(5f, 5f, 0f, false, true, -7f, -7f)
        lineToRelative(9f, -9f)
        arcToRelative(3.5f, 3.5f, 0f, false, true, 5f, 5f)
        lineToRelative(-9f, 9f)
        arcToRelative(2f, 2f, 0f, false, true, -3f, -3f)
        lineToRelative(8.5f, -8.5f)
    }

    val Mic: ImageVector = stroke("mic") {
        moveTo(9f, 5f)
        arcToRelative(3f, 3f, 0f, false, true, 6f, 0f)
        verticalLineTo(11f)
        arcToRelative(3f, 3f, 0f, false, true, -6f, 0f)
        close()
        moveTo(5f, 11f); arcToRelative(7f, 7f, 0f, false, false, 14f, 0f)
        moveTo(12f, 18f); verticalLineTo(22f)
    }

    /** Unit 11: office-style pushpin — "chat pinned to the top of the feed".
     *  A cap + a clamp plate + a needle; the same line style as its neighbours
     *  (the core Material set has no `PushPin`, and we do not pull in extended). */
    val Pin: ImageVector = stroke("pin") {
        moveTo(9f, 3f); lineTo(15f, 3f)
        moveTo(10f, 3f); lineTo(10f, 9f); lineTo(7f, 12.5f); lineTo(17f, 12.5f)
        lineTo(14f, 9f); lineTo(14f, 3f)
        moveTo(12f, 12.5f); lineTo(12f, 20f)
    }

    /** Unit 12: a bookmark — the entry to "Favourites". The same line style as
     *  its neighbours; in the core Material set `Bookmark` is filled, and we do not
     *  pull in extended (see [Pin]). */
    val Bookmark: ImageVector = stroke("bookmark") {
        moveTo(6f, 3f); lineTo(18f, 3f); lineTo(18f, 21f)
        lineTo(12f, 16f); lineTo(6f, 21f); lineTo(6f, 3f)
    }

    val Check2: ImageVector = stroke("check2") {
        moveTo(2f, 12f); lineTo(6f, 16f); lineTo(13f, 9f)
        moveTo(11f, 16f); lineTo(22f, 5f)
    }

    /** MSGR-DELIVERY: a single tick — "delivered" (the recipient's device
     *  confirmed receipt). The double [`Check2`] is reserved for "read". */
    val Check1: ImageVector = stroke("check1") {
        moveTo(4f, 12f); lineTo(9f, 17f); lineTo(20f, 6f)
    }

    /** MSGR-DELIVERY: "not delivered" — a triangle with an exclamation mark.
     *  Drawn in the error colour next to the retry button. */
    val Warning: ImageVector = stroke("warning") {
        moveTo(12f, 3f); lineTo(22f, 20f); lineTo(2f, 20f); close()
        moveTo(12f, 9f); lineTo(12f, 14f)
        moveTo(12f, 17f); lineTo(12f, 17.2f)
    }

    val Clock: ImageVector = stroke("clock") {
        // dial r≈9 (two half-arcs, like the Eye pupil)
        moveTo(3f, 12f)
        arcToRelative(9f, 9f, 0f, true, false, 18f, 0f)
        arcToRelative(9f, 9f, 0f, true, false, -18f, 0f)
        close()
        // hands: centre → 12 o'clock and centre → 4 o'clock
        moveTo(12f, 7f); lineTo(12f, 12f); lineTo(15.5f, 14f)
    }

    /** `PREKEY-NO-USER-SURFACE`: the letter waits for the recipient to return — a silhouette
     *  of the contact, crossed out by a slash. A separate GLYPH, not a shade of the clock:
     *  the comment on the status marks above already records the measurement by which
     *  "a tick that changed only its shade was read by the user as the same
     *  mark", and the same mistake cannot be repeated with a new state. */
    val PeerAway: ImageVector = stroke("peer_away") {
        // the same silhouette as `User` — the state is about the contact
        moveTo(16f, 8f)
        arcToRelative(4f, 4f, 0f, true, true, -8f, 0f)
        arcToRelative(4f, 4f, 0f, true, true, 8f, 0f)
        moveTo(4f, 21f); arcToRelative(8f, 8f, 0f, false, true, 16f, 0f)
        // a slash across the whole sign — "currently unavailable"
        moveTo(3f, 21f); lineTo(21f, 3f)
    }

    /** UX-D-3: via-relay double arrow ("⇄") — a Bubble shows that the
     *  message went through relays (transport hops > 0). Two arrows in
     *  opposite directions — the standard mesh-relay semantics. */
    val ViaRelay: ImageVector = stroke("via_relay") {
        // top: a horizontal arrow to the right
        moveTo(4f, 9f); lineTo(20f, 9f)
        moveTo(17f, 6f); lineTo(20f, 9f); lineTo(17f, 12f)
        // bottom: a horizontal arrow to the left
        moveTo(20f, 15f); lineTo(4f, 15f)
        moveTo(7f, 12f); lineTo(4f, 15f); lineTo(7f, 18f)
    }

    // TASK-182 item 5: menu glyphs, paths copied from `site/prototype/app.js`
    // (`PATHS`), same line style as the rest of the set.

    /** «⋮». The prototype draws it with stroke 3.2 so the dots read at 22 px. */
    val More: ImageVector = stroke("more", strokeWidth = 3.2f) {
        moveTo(12f, 5.5f); verticalLineToRelative(0.01f)
        moveTo(12f, 12f); verticalLineToRelative(0.01f)
        moveTo(12f, 18.5f); verticalLineToRelative(0.01f)
    }

    val BellOff: ImageVector = stroke("bell_off") {
        moveTo(9f, 4.5f); arcTo(6f, 6f, 0f, false, true, 18f, 11f); verticalLineToRelative(3f)
        moveTo(6f, 11f); verticalLineToRelative(3f); lineToRelative(-2f, 3f); horizontalLineToRelative(11f)
        moveTo(10f, 20f); arcToRelative(2f, 2f, 0f, false, false, 4f, 0f)
        moveTo(4f, 4f); lineToRelative(16f, 16f)
    }

    val Users: ImageVector = stroke("users") {
        moveTo(14f, 8f)
        arcToRelative(3.5f, 3.5f, 0f, true, true, -7f, 0f)
        arcToRelative(3.5f, 3.5f, 0f, true, true, 7f, 0f)
        moveTo(3f, 20f); arcToRelative(7.5f, 7.5f, 0f, false, true, 15f, 0f)
        moveTo(16.5f, 4.6f); arcToRelative(3.5f, 3.5f, 0f, false, true, 0f, 6.8f)
        moveTo(21f, 20f); arcToRelative(7.5f, 7.5f, 0f, false, false, -4f, -6.6f)
    }

    val PersonAdd: ImageVector = stroke("person_add") {
        moveTo(14f, 8f)
        arcToRelative(4f, 4f, 0f, true, true, -8f, 0f)
        arcToRelative(4f, 4f, 0f, true, true, 8f, 0f)
        moveTo(2f, 21f); arcToRelative(8f, 8f, 0f, false, true, 16f, 0f)
        moveTo(19f, 8f); verticalLineToRelative(6f)
        moveTo(16f, 11f); horizontalLineToRelative(6f)
    }

    /** Not in the prototype: [PersonAdd] without the vertical bar. */
    val PersonRemove: ImageVector = stroke("person_remove") {
        moveTo(14f, 8f)
        arcToRelative(4f, 4f, 0f, true, true, -8f, 0f)
        arcToRelative(4f, 4f, 0f, true, true, 8f, 0f)
        moveTo(2f, 21f); arcToRelative(8f, 8f, 0f, false, true, 16f, 0f)
        moveTo(16f, 11f); horizontalLineToRelative(6f)
    }

    /** Not in the prototype: a circle with a slash — "block". */
    val Block: ImageVector = stroke("block") {
        moveTo(21f, 12f)
        arcToRelative(9f, 9f, 0f, true, true, -18f, 0f)
        arcToRelative(9f, 9f, 0f, true, true, 18f, 0f)
        moveTo(5.6f, 5.6f); lineToRelative(12.8f, 12.8f)
    }

    /** Not in the prototype: a circle with a check — "unblock". */
    val Unblock: ImageVector = stroke("unblock") {
        moveTo(21f, 12f)
        arcToRelative(9f, 9f, 0f, true, true, -18f, 0f)
        arcToRelative(9f, 9f, 0f, true, true, 18f, 0f)
        moveTo(8f, 12f); lineToRelative(3f, 3f); lineToRelative(5f, -6f)
    }

    val Logout: ImageVector = stroke("logout") {
        moveTo(9f, 4f); horizontalLineTo(5f); verticalLineToRelative(16f); horizontalLineToRelative(4f)
        moveTo(13f, 8f); lineToRelative(4f, 4f); lineToRelative(-4f, 4f)
        moveTo(17f, 12f); horizontalLineTo(8f)
    }

    val X: ImageVector = stroke("x") {
        moveTo(6f, 6f); lineToRelative(12f, 12f)
        moveTo(18f, 6f); lineTo(6f, 18f)
    }

    val Edit: ImageVector = stroke("edit") {
        moveTo(4f, 20f); horizontalLineToRelative(4f); lineTo(18.5f, 9.5f)
        arcToRelative(2.1f, 2.1f, 0f, false, false, -3f, -3f)
        lineTo(5f, 17f); close()
        moveTo(13f, 7f); lineToRelative(3f, 3f)
    }

    val Trash: ImageVector = stroke("trash") {
        moveTo(4f, 7f); horizontalLineToRelative(16f)
        moveTo(9f, 7f); verticalLineTo(4f); horizontalLineToRelative(6f); verticalLineToRelative(3f)
        moveTo(6f, 7f); lineToRelative(1f, 13f); horizontalLineToRelative(10f); lineToRelative(1f, -13f)
        moveTo(10f, 11f); verticalLineToRelative(6f)
        moveTo(14f, 11f); verticalLineToRelative(6f)
    }

    val Reply: ImageVector = stroke("reply") {
        moveTo(9f, 7f); lineTo(4f, 12f); lineToRelative(5f, 5f)
        moveTo(4f, 12f); horizontalLineToRelative(9f)
        arcToRelative(7f, 7f, 0f, false, true, 7f, 7f); verticalLineToRelative(1f)
    }

    val Retry: ImageVector = stroke("retry") {
        moveTo(4f, 12f); arcToRelative(8f, 8f, 0f, true, false, 2.3f, -5.7f)
        moveTo(4f, 4f); verticalLineToRelative(5f); horizontalLineToRelative(5f)
    }

    val Image: ImageVector = stroke("image") {
        moveTo(4f, 5f); horizontalLineToRelative(16f); verticalLineToRelative(14f); horizontalLineTo(4f); close()
        moveTo(4f, 17f); lineToRelative(5f, -5f); lineToRelative(4f, 4f); lineToRelative(3f, -3f); lineToRelative(4f, 4f)
        moveTo(9f, 9.5f); horizontalLineToRelative(0.01f)
    }

    val File: ImageVector = stroke("file") {
        moveTo(14f, 3f); horizontalLineTo(7f)
        arcToRelative(1f, 1f, 0f, false, false, -1f, 1f); verticalLineToRelative(16f)
        arcToRelative(1f, 1f, 0f, false, false, 1f, 1f); horizontalLineToRelative(10f)
        arcToRelative(1f, 1f, 0f, false, false, 1f, -1f); verticalLineTo(8f); close()
        moveTo(14f, 3f); verticalLineToRelative(5f); horizontalLineToRelative(5f)
    }

    val Play: ImageVector = stroke("play") {
        moveTo(7f, 4.5f); verticalLineTo(19.5f); lineTo(19f, 12f); close()
    }

    val Pause: ImageVector = stroke("pause") {
        moveTo(8f, 5f); verticalLineTo(19f)
        moveTo(16f, 5f); verticalLineTo(19f)
    }

    /** TASK-415: the voice bubble's play glyph, filled (board `VoiceBubble`). */
    val PlaySolid: ImageVector = solid("play_solid") {
        moveTo(7f, 4.5f); verticalLineTo(19.5f); lineTo(19.5f, 12f); close()
    }

    /** TASK-415: the voice bubble's pause glyph, two filled bars. */
    val PauseSolid: ImageVector = solid("pause_solid") {
        moveTo(6f, 4.5f); horizontalLineToRelative(4.2f); verticalLineToRelative(15f); horizontalLineToRelative(-4.2f); close()
        moveTo(13.8f, 4.5f); horizontalLineToRelative(4.2f); verticalLineToRelative(15f); horizontalLineToRelative(-4.2f); close()
    }

    /** TASK-415: share from the media viewer (boards `ImageViewer`, `VideoPlayer`). */
    val Share: ImageVector = stroke("share") {
        moveTo(12f, 15f); verticalLineTo(3f)
        moveTo(7.5f, 7.5f); lineTo(12f, 3f); lineToRelative(4.5f, 4.5f)
        moveTo(5f, 12f); verticalLineToRelative(7f)
        arcToRelative(2f, 2f, 0f, false, false, 2f, 2f); horizontalLineToRelative(10f)
        arcToRelative(2f, 2f, 0f, false, false, 2f, -2f); verticalLineToRelative(-7f)
    }

    /** TASK-415: save to Downloads from the media viewer. */
    val Download: ImageVector = stroke("download") {
        moveTo(12f, 3f); verticalLineToRelative(12f)
        moveTo(7.5f, 10.5f); lineTo(12f, 15f); lineToRelative(4.5f, -4.5f)
        moveTo(5f, 20f); horizontalLineToRelative(14f)
    }

    /** TASK-415: the viewer's zoom hint, two corners drawn apart. */
    val Expand: ImageVector = stroke("expand") {
        moveTo(4f, 4f); lineToRelative(5f, 5f)
        moveTo(4f, 4f); horizontalLineToRelative(4f)
        moveTo(4f, 4f); verticalLineToRelative(4f)
        moveTo(20f, 20f); lineToRelative(-5f, -5f)
        moveTo(20f, 20f); horizontalLineToRelative(-4f)
        moveTo(20f, 20f); verticalLineToRelative(-4f)
    }

    /** TASK-396: a viewfinder with a scan line (artboard `Segmented`, "Сканировать"). */
    val Scan: ImageVector = stroke("scan") {
        moveTo(4f, 8f); verticalLineTo(5f); arcToRelative(1f, 1f, 0f, false, true, 1f, -1f); horizontalLineToRelative(3f)
        moveTo(16f, 4f); horizontalLineToRelative(3f); arcToRelative(1f, 1f, 0f, false, true, 1f, 1f); verticalLineToRelative(3f)
        moveTo(20f, 16f); verticalLineToRelative(3f); arcToRelative(1f, 1f, 0f, false, true, -1f, 1f); horizontalLineToRelative(-3f)
        moveTo(8f, 20f); horizontalLineTo(5f); arcToRelative(1f, 1f, 0f, false, true, -1f, -1f); verticalLineToRelative(-3f)
        moveTo(4f, 12f); horizontalLineToRelative(16f)
    }

    /** TASK-396: a phone with waves on both sides — the tap exchange ("Касание"). */
    val Tap: ImageVector = stroke("tap") {
        moveTo(9.5f, 2f); horizontalLineToRelative(5f); arcToRelative(2.5f, 2.5f, 0f, false, true, 2.5f, 2.5f)
        verticalLineToRelative(15f); arcToRelative(2.5f, 2.5f, 0f, false, true, -2.5f, 2.5f); horizontalLineToRelative(-5f)
        arcToRelative(2.5f, 2.5f, 0f, false, true, -2.5f, -2.5f); verticalLineToRelative(-15f)
        arcToRelative(2.5f, 2.5f, 0f, false, true, 2.5f, -2.5f); close()
        moveTo(2.5f, 9.5f); arcToRelative(6f, 6f, 0f, false, true, 0f, 5f)
        moveTo(20.5f, 9.5f); arcToRelative(6f, 6f, 0f, false, true, 0f, 5f)
    }

    /** TASK-396: two chain links ("Ссылка"). */
    val Link: ImageVector = stroke("link") {
        moveTo(10f, 14f); arcToRelative(4f, 4f, 0f, false, false, 5.7f, 0f); lineToRelative(3f, -3f)
        arcToRelative(4f, 4f, 0f, false, false, -5.7f, -5.7f); lineToRelative(-1f, 1f)
        moveTo(14f, 10f); arcToRelative(4f, 4f, 0f, false, false, -5.7f, 0f); lineToRelative(-3f, 3f)
        arcToRelative(4f, 4f, 0f, false, false, 5.7f, 5.7f); lineToRelative(1f, -1f)
    }
}
