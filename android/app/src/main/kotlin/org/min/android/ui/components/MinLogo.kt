// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.min.android.ui.theme.minColors

/**
 * The Min logo — the "fold-m" concept (MinLogos.fold, Min.html): two intersecting
 * chevrons, the second stroke is the accent. viewBox 32, stroke 2.4 round.
 */
@Composable
fun MinLogo(modifier: Modifier = Modifier, size: Dp = 72.dp) {
    val stroke1 = MaterialTheme.colorScheme.onBackground
    // TASK-394: the mark keeps the brand tone whatever accent is picked.
    val stroke2 = MaterialTheme.minColors.brand
    Canvas(modifier = modifier.size(size)) {
        val s = this.size.minDimension / 32f
        fun seg(vararg pts: Float): Path = Path().apply {
            moveTo(pts[0] * s, pts[1] * s)
            var i = 2
            while (i < pts.size) {
                lineTo(pts[i] * s, pts[i + 1] * s)
                i += 2
            }
        }
        val st = Stroke(width = 2.4f * s, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawPath(seg(5f, 23f, 13f, 9f, 16f, 14f), color = stroke1, style = st)
        drawPath(seg(16f, 14f, 19f, 9f, 27f, 23f), color = stroke2, style = st)
    }
}
