// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.foundation.background
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Canvas
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.ImageShader
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.ShaderBrush
import androidx.compose.ui.graphics.TileMode
import androidx.compose.ui.graphics.drawscope.CanvasDrawScope
import androidx.compose.ui.graphics.drawscope.ContentDrawScope
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.node.DrawModifierNode
import androidx.compose.ui.node.ModifierNodeElement
import androidx.compose.ui.node.invalidateDraw
import androidx.compose.ui.platform.InspectorInfo
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.LayoutDirection
import kotlin.math.roundToInt

/**
 * TASK-815 (decided 2026-12-17): a chat wallpaper is a [fill] and, chosen apart
 * from it, a [pattern] of thin lines over the fill in the [line] tone
 * ([wallpaperLineOf]). The patterns are Min's own drawings, nothing taken
 * from another app; no picture ships in the APK.
 */
@Immutable
data class ChatWallpaper(val fill: Color, val line: Color, val pattern: WallpaperPattern)

/**
 * The patterns in the picker's order; [NONE] is the plain fill. Each draws
 * one tile of [tileWidth] × [tileHeight] dp, in dp units, and the tile
 * repeats over the feed.
 */
enum class WallpaperPattern(internal val tileWidth: Float, internal val tileHeight: Float) {
    NONE(0f, 0f),
    MESH(96f, 96f),
    DOTS(24f, 24f),
    WAVES(64f, 28f),
    RHOMBS(40f, 40f),
    RINGS(72f, 72f),
    ;

    companion object {
        /** The pattern stored at [index]; an unknown index is the plain fill. */
        fun of(index: Int): WallpaperPattern = entries.getOrElse(index) { NONE }
    }
}

/**
 * The wallpaper stored as [colorIndex] (0 = the theme's page) and
 * [patternIndex] (0 = none), in the current theme. The single owner of the
 * mapping from the two settings to what the feed draws.
 */
@Composable
fun chatWallpaper(colorIndex: Int, patternIndex: Int): ChatWallpaper {
    val fill = chatWallpaperColor(colorIndex, MaterialTheme.colorScheme.background)
    val dark = LocalIsDarkTheme.current
    return remember(fill, dark, patternIndex) {
        ChatWallpaper(fill, wallpaperLineOf(fill, dark), WallpaperPattern.of(patternIndex))
    }
}

/** The whole wallpaper: its fill, and its pattern over it. */
fun Modifier.chatWallpaper(wallpaper: ChatWallpaper): Modifier = background(wallpaper.fill).wallpaperPattern(wallpaper)

/** The pattern alone, for a ground that paints the fill itself ([org.min.android.ui.components.UnderGlassBar]). */
fun Modifier.wallpaperPattern(wallpaper: ChatWallpaper): Modifier =
    if (wallpaper.pattern == WallpaperPattern.NONE) this else this then PatternElement(wallpaper.pattern, wallpaper.line)

private data class PatternElement(val pattern: WallpaperPattern, val line: Color) : ModifierNodeElement<PatternNode>() {
    override fun create() = PatternNode(pattern, line)

    override fun update(node: PatternNode) = node.set(pattern, line)

    override fun InspectorInfo.inspectableProperties() {
        name = "wallpaperPattern"
        properties["pattern"] = pattern
        properties["line"] = line
    }
}

/**
 * Draws the pattern as one repeating tile: the tile is rendered once per
 * pattern, tone and density and kept, so a scrolling feed redraws one
 * rectangle, not every line.
 */
private class PatternNode(private var pattern: WallpaperPattern, private var line: Color) : Modifier.Node(), DrawModifierNode {
    private var brush: Brush? = null
    private var brushDensity = 0f

    fun set(pattern: WallpaperPattern, line: Color) {
        if (pattern == this.pattern && line == this.line) return
        this.pattern = pattern
        this.line = line
        brush = null
        invalidateDraw()
    }

    override fun ContentDrawScope.draw() {
        val tile = brush?.takeIf { brushDensity == density } ?: tileBrush(pattern, line).also {
            brush = it
            brushDensity = density
        }
        drawRect(tile)
        drawContent()
    }
}

private fun Density.tileBrush(pattern: WallpaperPattern, line: Color): Brush {
    val w = (pattern.tileWidth * density).roundToInt().coerceAtLeast(1)
    val h = (pattern.tileHeight * density).roundToInt().coerceAtLeast(1)
    val bitmap = ImageBitmap(w, h)
    CanvasDrawScope().draw(this, LayoutDirection.Ltr, Canvas(bitmap), Size(w.toFloat(), h.toFloat())) {
        // One unit is one dp of the tile; the parts that cross an edge are
        // drawn again from the neighbouring tiles, so the repeat is seamless.
        scale(w / pattern.tileWidth, h / pattern.tileHeight, pivot = Offset.Zero) {
            for (dx in -1..1) for (dy in -1..1) {
                translate(dx * pattern.tileWidth, dy * pattern.tileHeight) { drawTile(pattern, line) }
            }
        }
    }
    return ShaderBrush(ImageShader(bitmap, TileMode.Repeated, TileMode.Repeated))
}

private fun DrawScope.drawTile(pattern: WallpaperPattern, line: Color) {
    when (pattern) {
        WallpaperPattern.NONE -> Unit
        WallpaperPattern.MESH -> {
            for ((a, b) in MESH_EDGES) drawLine(line, MESH_NODES[a], MESH_NODES[b], THIN_LINE)
            for (node in MESH_NODES) drawCircle(line, MESH_NODE_RADIUS, node)
        }
        WallpaperPattern.DOTS -> for (dot in DOTS) drawCircle(line, DOT_RADIUS, dot)
        WallpaperPattern.WAVES -> drawPath(WAVE, line, style = Stroke(WAVE_LINE))
        WallpaperPattern.RHOMBS -> drawPath(RHOMB, line, style = Stroke(THIN_LINE))
        WallpaperPattern.RINGS -> for (centre in RING_CENTRES) for (r in RING_RADII) {
            drawCircle(line, r, centre, style = Stroke(THIN_LINE))
        }
    }
}

// The geometry of each tile, in dp, as drawn on the agreed mockup
// (`target/design/1217/index.html`, `patternSvg`).
private const val THIN_LINE = 1.1f
private const val WAVE_LINE = 1.5f
private const val MESH_NODE_RADIUS = 2.4f
private const val DOT_RADIUS = 1.8f

private val MESH_NODES = listOf(
    Offset(8f, 12f), Offset(40f, 6f), Offset(76f, 20f),
    Offset(22f, 44f), Offset(58f, 40f), Offset(90f, 56f),
    Offset(10f, 78f), Offset(46f, 72f), Offset(80f, 88f),
)
private val MESH_EDGES = listOf(
    0 to 1, 1 to 2, 0 to 3, 1 to 4, 2 to 4, 2 to 5, 3 to 4,
    4 to 5, 3 to 6, 4 to 7, 5 to 8, 6 to 7, 7 to 8,
)
private val DOTS = listOf(Offset(6f, 6f), Offset(18f, 18f))
private val WAVE = Path().apply {
    moveTo(0f, 14f)
    cubicTo(16f, 4f, 16f, 4f, 32f, 14f)
    cubicTo(48f, 24f, 48f, 24f, 64f, 14f)
}
private val RHOMB = Path().apply {
    moveTo(20f, 1f)
    lineTo(39f, 20f)
    lineTo(20f, 39f)
    lineTo(1f, 20f)
    close()
}

// The corners of a ring tile are the centre of its neighbours, drawn by the wrap.
private val RING_CENTRES = listOf(Offset(0f, 0f), Offset(36f, 36f))
private val RING_RADII = listOf(10f, 20f, 30f)
