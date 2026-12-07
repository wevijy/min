// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.app.UiModeManager
import android.content.Context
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shape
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
import com.kyant.backdrop.effects.colorControls
import com.kyant.backdrop.effects.lens
import com.kyant.backdrop.isRenderEffectSupported
import org.min.android.ui.theme.GLASS_ENABLED
import org.min.android.ui.theme.MinGlass
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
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
 * under the bar show through the tint.
 *
 * No insets here: the root of MainActivity owns them, the keyboard included.
 */
@Composable
fun UnderGlassBar(
    ground: Color,
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.(barHeight: Dp) -> Unit,
    bar: @Composable ColumnScope.(backdrop: Backdrop?) -> Unit,
) {
    val backdrop = rememberGlassBackdrop()
    val density = LocalDensity.current
    var barPx by remember { mutableIntStateOf(0) }
    Box(modifier) {
        Box(Modifier.fillMaxSize().glassSource(backdrop).background(ground)) {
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
private fun rememberGlassBackdrop(): LayerBackdrop? =
    if (GLASS_ENABLED && isRenderEffectSupported()) rememberLayerBackdrop() else null

private fun Modifier.glassSource(backdrop: LayerBackdrop?): Modifier =
    if (backdrop == null) this else layerBackdrop(backdrop)

/**
 * The glass of a bar as this device and its settings allow: the theme's,
 * or the solid one when the system asks for more contrast.
 */
@Composable
fun currentGlass(): MinGlass {
    val glass = MaterialTheme.minGlass
    return if (systemAsksForContrast()) glass.opaqueGlass() else glass
}

/**
 * The panel of a floating bar in [shape]: blur, saturation and (API 33+) a
 * lens at the rim over [backdrop]; the backing where there is no backdrop or
 * the glass has no blur. No shadow and no specular highlight — calm, not shiny.
 */
fun Modifier.glassPanel(glass: MinGlass, backdrop: Backdrop?, shape: Shape): Modifier {
    val panel = if (backdrop != null && glass.blur.value > 0f) {
        drawBackdrop(
            backdrop = backdrop,
            shape = { shape },
            effects = {
                colorControls(saturation = glass.saturation)
                blur(glass.blur.toPx())
                // A no-op below API 33 (no runtime shaders there). A shader the
                // device's compiler refuses (Robolectric's Skia does) leaves the
                // blur alone instead of taking the screen down; lens() trims the
                // padding before it builds the shader, so that is put back.
                val blurPadding = padding
                runCatching { lens(glass.lensHeight.toPx(), glass.lensAmount.toPx()) }
                    .onFailure {
                        padding = blurPadding
                        Timber.w(it, "glass: lens shader refused, blur only")
                    }
            },
            highlight = null,
            shadow = null,
            onDrawSurface = { drawRect(glass.tint) },
        )
    } else {
        clip(shape).background(glass.backing)
    }
    return panel.border(glass.edgeWidth, glass.edge, shape)
}

/**
 * Android names no "reduce transparency" setting (none in SDK 37). The two
 * nearest the system exposes stand in: the contrast level (API 34) and
 * high-contrast text (API 36). Either makes the glass solid.
 */
@Composable
private fun systemAsksForContrast(): Boolean {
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

private fun readContrastWish(context: Context): Boolean {
    val moreContrast = Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE &&
        (context.getSystemService(UiModeManager::class.java)?.contrast ?: 0f) > 0f
    val highContrastText = Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA &&
        context.getSystemService(AccessibilityManager::class.java)?.isHighContrastTextEnabled == true
    return moreContrast || highContrastText
}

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
