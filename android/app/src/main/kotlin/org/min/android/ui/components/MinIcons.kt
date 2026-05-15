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
 * Подмножество line-иконок из Min.html Icon (viewBox 24, stroke 1.7, round),
 * нужное для 4c (back/qr/eye/copy). Базовый stroke чёрный — перекрашивается
 * через `Icon(tint = …)` (ColorFilter.tint). Полный набор — по мере фаз.
 */
object MinIcons {

    private fun stroke(iconName: String, body: PathBuilder.() -> Unit): ImageVector =
        ImageVector.Builder(
            name = iconName,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
        ).apply {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.7f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
                pathBuilder = body,
            )
        }.build()

    val Back: ImageVector = stroke("back") {
        moveTo(15f, 6f); lineTo(9f, 12f); lineTo(15f, 18f)
    }

    val Qr: ImageVector = stroke("qr") {
        // три «finder» квадрата
        moveTo(3f, 3f); lineTo(10f, 3f); lineTo(10f, 10f); lineTo(3f, 10f); close()
        moveTo(14f, 3f); lineTo(21f, 3f); lineTo(21f, 10f); lineTo(14f, 10f); close()
        moveTo(3f, 14f); lineTo(10f, 14f); lineTo(10f, 21f); lineTo(3f, 21f); close()
        // данные (упрощённо)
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
        // зрачок r≈3
        moveTo(15f, 12f)
        arcToRelative(3f, 3f, 0f, true, false, -6f, 0f)
        arcToRelative(3f, 3f, 0f, true, false, 6f, 0f)
    }

    val Copy: ImageVector = stroke("copy") {
        moveTo(8f, 8f); lineTo(20f, 8f); lineTo(20f, 20f); lineTo(8f, 20f); close()
        moveTo(16f, 8f); lineTo(16f, 5f); lineTo(5f, 5f); lineTo(5f, 16f); lineTo(8f, 16f)
    }
}
