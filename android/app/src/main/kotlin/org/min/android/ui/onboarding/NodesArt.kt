package org.min.android.ui.onboarding

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.unit.dp
import org.min.android.ui.theme.minColors

/**
 * Onboarding-метафора: граф связанных узлов (Min.html NodesArt, viewBox 220×180).
 * «Ты»-узел (accent) пульсирует r 8→9.5→8 ≈2.2s; вокруг — radial-glow.
 */
@Composable
fun NodesArt(modifier: Modifier = Modifier) {
    val primary = MaterialTheme.colorScheme.primary
    val accent = MaterialTheme.minColors.accent
    val pulse by rememberInfiniteTransition(label = "nodes").animateFloat(
        initialValue = 8f,
        targetValue = 9.5f,
        animationSpec = infiniteRepeatable(tween(1100), RepeatMode.Reverse),
        label = "you",
    )
    Canvas(modifier = modifier.size(220.dp, 180.dp)) {
        val s = size.width / 220f
        fun pt(x: Float, y: Float) = Offset(x * s, y * s)
        val lines = listOf(
            40f to 40f to (180f to 60f),
            40f to 40f to (110f to 130f),
            180f to 60f to (110f to 130f),
            180f to 60f to (170f to 140f),
            110f to 130f to (170f to 140f),
            40f to 40f to (70f to 110f),
        )
        lines.forEach { (a, b) ->
            drawLine(
                color = primary.copy(alpha = 0.45f),
                start = pt(a.first, a.second),
                end = pt(b.first, b.second),
                strokeWidth = 1.2f * s,
            )
        }
        listOf(
            Triple(40f, 40f, 5f),
            Triple(180f, 60f, 5f),
            Triple(70f, 110f, 4f),
            Triple(170f, 140f, 5f),
        ).forEach { (x, y, r) ->
            drawCircle(color = primary, radius = r * s, center = pt(x, y))
        }
        // «ты» — glow + пульсирующий accent-узел
        val you = pt(110f, 130f)
        drawCircle(
            brush = Brush.radialGradient(
                colors = listOf(accent.copy(alpha = 0.8f), accent.copy(alpha = 0f)),
                center = you,
                radius = 22f * s,
            ),
            radius = 22f * s,
            center = you,
        )
        drawCircle(color = accent, radius = pulse * s, center = you)
    }
}
