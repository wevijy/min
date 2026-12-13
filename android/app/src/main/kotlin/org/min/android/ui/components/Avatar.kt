// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.ui.platform.LocalDensity
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.min.android.media.ImageAttachment
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Avatar "gradient + initial" from the name — the formula matches Min.html Avatar:
 * hue = (code0*37 + code1*7) % 360, s=30%, gradient hsl(h,32%) → hsl(h+25,22%)
 * under 135° (top-left → bottom-right). The initial is the first letter/digit, white.
 *
 * MSGR-PROFILE: [photo] — the photo as BYTES (WebP; own from `ProfileStore`, others'
 * from `min:avatar`). Unit 16 replaced the content URI with them: the picker grant
 * lives until restart, and the photo silently turned into an initial. When the bytes
 * are set and decodable, we render the photo (cropped to a circle); otherwise fall back to
 * the name-derived one (initial + gradient). [hueOverride] overrides the hue. Decoding is
 * off-main (produceState + Dispatchers.IO); corrupt bytes ⇒ initial.
 *
 * [color] — a free colour from the wheel; it overrides [hueOverride] and picks
 * black or white ink by contrast ([avatarLook]).
 */
@Composable
fun Avatar(
    name: String,
    size: Dp = 40.dp,
    hueOverride: Int? = null,
    photo: ByteArray? = null,
    color: AvatarColor? = null,
) {
    // See LINT-APP-GATE-8-ERRORS: `ProduceStateDoesNotAssignValue` does not understand
    // the `produceState` overload with keys (worked around by hand, five times). The key is
    // the bytes themselves: without it the photo would not redraw when the avatar changes.
    @Suppress("ProduceStateDoesNotAssignValue")
    val bitmap: ImageBitmap? by produceState<ImageBitmap?>(initialValue = null, photo) {
        value = photo?.takeIf { it.isNotEmpty() }?.let { bytes ->
            withContext(Dispatchers.IO) {
                runCatching {
                    // `INBOUND-IMAGE-DECODE-NO-PIXEL-CAP`: a peer's avatar is
                    // untrusted input, the wire cap is in bytes, and the
                    // allocation is driven by numbers in the header.
                    ImageAttachment.decodeInbound(bytes)?.asImageBitmap()
                }.getOrNull()
            }
        }
    }

    val hue = (hueOverride ?: nameHue(name)).toFloat()
    val look = color?.let { avatarLook(it) }
    val c1: Color
    val c2: Color
    if (color != null && look != null) {
        c1 = Color.hsl(color.h.toFloat(), color.s / 100f, color.l / 100f)
        c2 = Color.hsl(color.h.toFloat(), color.s / 100f, look.secondLightness / 100f)
    } else {
        c1 = Color.hsl(hue, 0.30f, 0.32f)
        c2 = Color.hsl((hue + 25f) % 360f, 0.30f, 0.22f)
    }
    val ink = if (look == null || look.whiteInk) Color.White else Color.Black
    val initial = name.firstOrNull { it.isLetterOrDigit() }?.uppercaseChar()?.toString() ?: "?"
    Box(
        modifier = Modifier
            .size(size)
            .clip(CircleShape)
            .background(Brush.linearGradient(listOf(c1, c2))),
        contentAlignment = Alignment.Center,
    ) {
        val bmp = bitmap
        if (bmp != null) {
            Image(
                bitmap = bmp,
                contentDescription = null,
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize(),
            )
        } else {
            Text(
                text = initial,
                color = ink,
                fontWeight = FontWeight.SemiBold,
                // TASK-719 (design audit №55): sized from the circle in dp, so a
                // larger system font does not push the letter out of it.
                fontSize = with(LocalDensity.current) { (size * 0.42f).toSp() },
            )
        }
    }
}
