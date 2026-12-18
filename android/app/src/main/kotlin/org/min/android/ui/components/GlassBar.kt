// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.app.UiModeManager
import android.content.Context
import android.graphics.BlendMode
import android.graphics.ColorMatrixColorFilter
import android.graphics.Shader
import android.os.Build
import android.view.accessibility.AccessibilityManager
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.annotation.RequiresApi
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.asComposeRenderEffect
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.kyant.backdrop.Backdrop
import com.kyant.backdrop.backdrops.LayerBackdrop
import com.kyant.backdrop.backdrops.layerBackdrop
import com.kyant.backdrop.backdrops.rememberLayerBackdrop
import com.kyant.backdrop.drawBackdrop
import com.kyant.backdrop.effects.blur
import com.kyant.backdrop.effects.colorFilter
import com.kyant.backdrop.effects.lens
import com.kyant.backdrop.RuntimeShader
import com.kyant.backdrop.RuntimeShaderCache
import com.kyant.backdrop.highlight.Highlight
import com.kyant.backdrop.isRenderEffectSupported
import com.kyant.backdrop.highlight.HighlightStyle
import com.kyant.backdrop.shadow.Shadow
import org.min.android.MinApp
import org.min.android.ui.theme.GLASS_ENABLED
import org.min.android.ui.theme.MinGlass
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.backdropMatrix
import org.min.android.ui.theme.minGlass
import org.min.android.ui.theme.opaqueGlass
import timber.log.Timber

/**
 * TASK-644: content that scrolls under a floating bottom bar, so the bar's
 * glass has something to blur. [content] gets the bar's height for its own
 * bottom padding (the last row must scroll clear of the bar); [bar] gets the
 * backdrop to blur, or null where there is no glass.
 *
 * [ground] is painted under the content inside the captured layer: without
 * it the blurred layer is see-through where no row is, and the sharp rows
 * under the bar show through the tint. [groundPattern] draws over the ground
 * in the same layer (TASK-815: the chat wallpaper's pattern), so the glass
 * blurs it as well.
 *
 * No insets here: the root of MainActivity owns them, the keyboard included.
 */
@Composable
fun UnderGlassBar(
    ground: Color,
    modifier: Modifier = Modifier,
    groundPattern: Modifier = Modifier,
    content: @Composable BoxScope.(barHeight: Dp) -> Unit,
    bar: @Composable ColumnScope.(backdrop: Backdrop?) -> Unit,
) {
    val backdrop = rememberGlassBackdrop()
    val density = LocalDensity.current
    var barPx by remember { mutableIntStateOf(0) }
    Box(modifier) {
        Box(Modifier.fillMaxSize().glassSource(backdrop).background(ground).then(groundPattern)) {
            content(with(density) { barPx.toDp() })
        }
        Column(
            Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .onSizeChanged { barPx = it.height },
        ) {
            bar(backdrop)
        }
    }
}

/** The layer the glass blurs; none where this device draws no glass. */
@Composable
private fun rememberGlassBackdrop(): LayerBackdrop? {
    val effects = glassEffectsSupported()
    // TASK-644: the debug probe is read from prefs before any panel asks for it.
    val prefs = (LocalContext.current.applicationContext as? MinApp)?.prefs
    remember(prefs) { GlassProbe.isOn(prefs) }
    NoteGlassChoiceOnce(effects)
    return if (effects) rememberLayerBackdrop() else null
}

/**
 * TASK-644: a phone that shows no glass (decided 2026-12-07, Android 16) says
 * why in its journal: the release, whether render effects run, the two
 * system wishes that make the glass solid and the debug probe. Once per
 * process; numbers only, as the journal keeps them (`DiagTree`). The report
 * header carries the full line, device and SoC included
 * ([GlassDiagnostics.line]), read when the report is built.
 */
@Composable
private fun NoteGlassChoiceOnce(effects: Boolean) {
    val context = LocalContext.current
    LaunchedEffect(Unit) {
        if (glassChoiceNoted.compareAndSet(false, true)) {
            Timber.i(
                "glass: sdk %d effects %b contrast %.2f outline text %b probe %b",
                Build.VERSION.SDK_INT,
                effects,
                systemContrast(context) ?: Float.NaN,
                systemOutlineText(context) == true,
                GlassProbe.current,
            )
        }
    }
}

private val glassChoiceNoted = java.util.concurrent.atomic.AtomicBoolean(false)

/** Whether this build and release draw glass at all (render effects, API 31+). */
internal fun glassEffectsSupported(): Boolean = GLASS_ENABLED && isRenderEffectSupported()

private fun Modifier.glassSource(backdrop: LayerBackdrop?): Modifier =
    if (backdrop == null) this else layerBackdrop(backdrop)

/**
 * The glass of a bar as this device and its settings allow: the theme's,
 * or the solid one when the system asks for more contrast.
 */
@Composable
fun currentGlass(): MinGlass {
    val glass = MaterialTheme.minGlass
    return if (systemGlassSolidReason() != null) glass.opaqueGlass() else glass
}

/**
 * The panel of a floating bar in [shape]: saturation, blur and (API 33+) a
 * lens at the rim over [backdrop], under the glass tint, with a specular
 * highlight along the edge and a soft shadow; the backing and its rim where
 * there is no backdrop or the glass has no blur. Put [glassInk] right after
 * it, before the padding, so the captions get their halo.
 *
 * TASK-644: in a debug build [GlassProbe] drops the lens and the highlight
 * (the two runtime shaders) and keeps blur and tint.
 */
fun Modifier.glassPanel(glass: MinGlass, backdrop: Backdrop?, shape: Shape): Modifier =
    if (backdrop != null && glass.blurs()) {
        val layers = glassLayers(GlassProbe.current)
        drawBackdrop(
            backdrop = backdrop,
            shape = { shape },
            effects = {
                colorFilter(ColorFilter.colorMatrix(glass.backdropMatrix()))
                blur(glass.blur.toPx())
                // A no-op below API 33 (no runtime shaders there). A shader the
                // device's compiler refuses (Robolectric's Skia does) leaves the
                // blur alone instead of taking the screen down; lens() trims the
                // padding before it builds the shader, so that is put back.
                val blurPadding = padding
                if (GlassLayer.LENS in layers) {
                    runCatching { lens(glass.lensHeight.toPx(), glass.lensAmount.toPx(), /* depthEffect = */ true) }
                        .onFailure {
                            padding = blurPadding
                            GlassDiagnostics.noteLensRefused()
                            Timber.w(it, "glass: lens shader refused, blur only")
                        }
                }
            },
            highlight = {
                if (GlassLayer.SPECULAR in layers) {
                    Highlight(width = glass.specularWidth, alpha = glass.specularAlpha, style = GuardedSpecular)
                } else {
                    null
                }
            },
            shadow = { Shadow() },
            onDrawSurface = { drawRect(glass.tint) },
        )
    } else {
        clip(shape).background(glass.backing).border(glass.edgeWidth, glass.edge, shape)
    }

/**
 * The library's specular rim, or a plain one where the device's shader
 * compiler refuses its shader, as [glassPanel] does for the lens. Robolectric's
 * Skia rejects the shader's `layout(color)` uniform, and the JVM previews of
 * the glass threw out of draw (TASK-675). The refusal is remembered, so the
 * shader is not tried again on every frame.
 */
private object GuardedSpecular : HighlightStyle by HighlightStyle.Default {
    @Volatile
    private var refused = false

    override fun DrawScope.createShader(shape: Shape, runtimeShaderCache: RuntimeShaderCache): RuntimeShader? {
        if (refused) return null
        return runCatching { with(HighlightStyle.Default) { createShader(shape, runtimeShaderCache) } }
            .onFailure {
                refused = true
                GlassDiagnostics.noteSpecularRefused()
                Timber.w(it, "glass: specular shader refused, plain rim")
            }
            .getOrNull()
    }
}

/**
 * The halo of the captions on a blurred panel: everything drawn inside —
 * labels, icons, typed text, the cursor — gets a dilated copy of itself in
 * [MinGlass.halo] underneath. A no-op where [glassPanel] draws the backing:
 * the inks read on it without help.
 */
fun Modifier.glassInk(glass: MinGlass, backdrop: Backdrop?): Modifier =
    if (backdrop != null && glass.blurs() && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        graphicsLayer { renderEffect = haloEffect(glass.halo, glass.haloRadius.toPx(), glass.haloSpread) }
    } else {
        this
    }

private fun MinGlass.blurs(): Boolean = blur.value > 0f

/**
 * Blur the content's alpha, push it toward full by [spread] (clamped), paint
 * it [halo]'s colour at [halo]'s alpha, and draw the content over it.
 */
@RequiresApi(Build.VERSION_CODES.S)
private fun haloEffect(halo: Color, radiusPx: Float, spread: Float): androidx.compose.ui.graphics.RenderEffect {
    val recolour = android.graphics.ColorMatrix(
        floatArrayOf(
            0f, 0f, 0f, 0f, halo.red * CHANNEL_MAX,
            0f, 0f, 0f, 0f, halo.green * CHANNEL_MAX,
            0f, 0f, 0f, 0f, halo.blue * CHANNEL_MAX,
            0f, 0f, 0f, spread, 0f,
        ),
    )
    val fade = android.graphics.ColorMatrix().apply { setScale(1f, 1f, 1f, halo.alpha) }
    val blurred = android.graphics.RenderEffect.createBlurEffect(radiusPx, radiusPx, Shader.TileMode.DECAL)
    val solid = android.graphics.RenderEffect.createColorFilterEffect(ColorMatrixColorFilter(recolour), blurred)
    val faded = android.graphics.RenderEffect.createColorFilterEffect(ColorMatrixColorFilter(fade), solid)
    val content = android.graphics.RenderEffect.createOffsetEffect(0f, 0f)
    return android.graphics.RenderEffect.createBlendModeEffect(faded, content, BlendMode.SRC_OVER)
        .asComposeRenderEffect()
}

/** Offsets of an Android colour matrix are in 0..255. */
private const val CHANNEL_MAX = 255f

/**
 * Android names no "reduce transparency" setting (none in SDK 37). The two
 * nearest the system exposes stand in: the contrast level (API 34) and
 * high-contrast text (API 36). Either makes the glass solid; the reason is
 * null when neither is on. TASK-644: the Appearance screen names it.
 */
@Composable
fun systemGlassSolidReason(): GlassSolidReason? {
    val context = LocalContext.current
    var asks by remember(context) { mutableStateOf(readContrastWish(context)) }
    DisposableEffect(context) {
        val executor = ContextCompat.getMainExecutor(context)
        val refresh = { asks = readContrastWish(context) }
        val uiMode = context.getSystemService(UiModeManager::class.java)
        val a11y = context.getSystemService(AccessibilityManager::class.java)
        val contrastListener = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && uiMode != null) {
            UiModeManager.ContrastChangeListener { refresh() }.also { uiMode.addContrastChangeListener(executor, it) }
        } else {
            null
        }
        val textListener = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA && a11y != null) {
            AccessibilityManager.HighContrastTextStateChangeListener { refresh() }
                .also { a11y.addHighContrastTextStateChangeListener(executor, it) }
        } else {
            null
        }
        onDispose {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && contrastListener != null) {
                uiMode?.removeContrastChangeListener(contrastListener)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA && textListener != null) {
                a11y?.removeHighContrastTextStateChangeListener(textListener)
            }
        }
    }
    return asks
}

private fun readContrastWish(context: Context): GlassSolidReason? =
    glassSolidReason(systemContrast(context), systemOutlineText(context))

/**
 * Rows, a white block (a photo at its worst) and an accent block run under
 * the tab bar, so the screenshot shows what the glass does with them.
 */
@MinPreviews
@Composable
private fun UnderGlassBarPreview() {
    MinPreviewSurface {
        UnderGlassBar(
            ground = MaterialTheme.colorScheme.background,
            modifier = Modifier.height(PREVIEW_HEIGHT),
            content = {
                Column(
                    modifier = Modifier.fillMaxSize().padding(MinSpacing.s16),
                    verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
                ) {
                    repeat(3) {
                        Text("Anna: see you at the station at six", color = MaterialTheme.colorScheme.onBackground)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
                        Box(Modifier.weight(1f).height(PREVIEW_BLOCK).background(Color.White))
                        Box(Modifier.weight(1f).height(PREVIEW_BLOCK).background(MaterialTheme.colorScheme.primary))
                    }
                }
            },
        ) { backdrop ->
            BottomTabBar(current = MinTab.Chats.route, onTab = {}, backdrop = backdrop, contactsBadge = 2)
        }
    }
}

private val PREVIEW_HEIGHT = 240.dp
private val PREVIEW_BLOCK = 120.dp
