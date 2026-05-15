package org.min.android.ui.onboarding

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.unit.dp
import org.min.android.ui.theme.minColors

/**
 * Декоративный QR (Min.html FakeQr) — НЕ настоящий код. 17×17, детерминированный
 * паттерн + 3 finder-квадрата. Реальный contact-QR — Phase 4e.
 */
@Composable
fun FakeQr(modifier: Modifier = Modifier) {
    val fg = MaterialTheme.colorScheme.onSurface
    val accent = MaterialTheme.minColors.accent
    val surface = MaterialTheme.colorScheme.surface
    val border = MaterialTheme.minColors.border
    val n = 17

    fun rnd(i: Int): Int = (((i.toLong() * 2654435761L) xor 0xC0DEL) and 1L).toInt()

    Canvas(
        modifier = modifier
            .background(surface, RoundedCornerShape(18.dp))
            .border(1.dp, border, RoundedCornerShape(18.dp))
            .padding(14.dp)
            .size(180.dp),
    ) {
        val cell = size.width / n
        fun rect(cx: Int, cy: Int, w: Int, h: Int, c: androidx.compose.ui.graphics.Color) {
            drawRect(
                color = c,
                topLeft = Offset(cx * cell, cy * cell),
                size = Size(w * cell, h * cell),
            )
        }
        for (y in 0 until n) for (x in 0 until n) {
            val inFinder = (x < 7 && y < 7) || (x > 9 && y < 7) || (x < 7 && y > 9)
            if (inFinder) continue
            if (rnd(y * n + x) == 0) continue
            val isAccent = (x == 8 && y == 8) || (x + y) % 11 == 0
            rect(x, y, 1, 1, if (isAccent) accent else fg)
        }
        // 3 finder-квадрата: внешний 6×6 fg, внутр. 4×4 surface, центр 2×2 fg
        listOf(0 to 0, 11 to 0, 0 to 11).forEach { (fx, fy) ->
            rect(fx, fy, 6, 6, fg)
            rect(fx + 1, fy + 1, 4, 4, surface)
            rect(fx + 2, fy + 2, 2, 2, fg)
        }
    }
}
