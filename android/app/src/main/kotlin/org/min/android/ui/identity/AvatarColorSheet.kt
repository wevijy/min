// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.Canvas
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.setProgress
import androidx.compose.ui.unit.dp
import kotlin.math.cos
import kotlin.math.roundToInt
import kotlin.math.sin
import org.min.android.R
import org.min.android.ui.components.AVATAR_LIGHTNESS_RANGE
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.AvatarColor
import org.min.android.ui.components.PillButton
import org.min.android.ui.components.nameHue
import org.min.android.ui.components.wheelPick
import org.min.android.ui.theme.AutoSwatchEnd
import org.min.android.ui.theme.AutoSwatchStart
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes

private val WHEEL_SIZE = 200.dp

/** Starting draft of the picker when no free colour is saved (the prototype's auto look). */
private const val AUTO_SATURATION = 30
private const val AUTO_LIGHTNESS = 32

/**
 * Avatar colour picker: a preview, an "auto" button, a hue/saturation wheel
 * and a lightness slider. [saved] `null` means auto — the name-derived
 * gradient tinted by [hueOverride]. [onSave] receives the new colour, or
 * `null` for auto.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AvatarColorSheet(
    name: String,
    hueOverride: Int?,
    saved: AvatarColor?,
    onSave: (AvatarColor?) -> Unit,
    onDismiss: () -> Unit,
) {
    var draft by remember {
        mutableStateOf(saved ?: AvatarColor(hueOverride ?: nameHue(name), AUTO_SATURATION, AUTO_LIGHTNESS))
    }
    var auto by remember { mutableStateOf(saved == null) }
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = MaterialTheme.colorScheme.surface,
    ) {
        Column(
            modifier = Modifier.padding(start = MinSpacing.s24, end = MinSpacing.s24, bottom = MinSpacing.s24),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s16),
        ) {
            Text(
                stringResource(R.string.profile_avatar_color),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Avatar(
                    name = name,
                    size = 92.dp,
                    hueOverride = hueOverride,
                    color = if (auto) null else draft,
                )
                AutoButton(selected = auto, onClick = { auto = true })
            }
            ColorWheel(
                draft = draft,
                showHandle = !auto,
                onPick = {
                    draft = it
                    auto = false
                },
            )
            LightnessSlider(
                draft = draft,
                onChange = {
                    draft = draft.copy(l = it)
                    auto = false
                },
            )
            PillButton(
                text = stringResource(R.string.id_save),
                onClick = { onSave(if (auto) null else draft) },
                primary = true,
                modifier = Modifier.fillMaxWidth(),
            )
            PillButton(
                text = stringResource(R.string.cancel),
                onClick = onDismiss,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun AutoButton(selected: Boolean, onClick: () -> Unit) {
    val label = stringResource(R.string.profile_avatar_color_auto)
    Box(
        modifier = Modifier
            .size(MinDimens.touchTarget)
            .then(
                if (selected) {
                    Modifier.border(2.dp, MaterialTheme.colorScheme.onSurface, CircleShape)
                } else {
                    Modifier
                },
            )
            .padding(MinSpacing.s4)
            .clip(CircleShape)
            .background(Brush.linearGradient(listOf(AutoSwatchStart, AutoSwatchEnd)))
            .clickable(role = Role.Button, onClick = onClick)
            .semantics {
                contentDescription = label
                this.selected = selected
            },
        contentAlignment = Alignment.Center,
    ) {
        Text("A", color = Color.White, style = MaterialTheme.typography.titleMedium)
    }
}

@Composable
private fun ColorWheel(draft: AvatarColor, showHandle: Boolean, onPick: (AvatarColor) -> Unit) {
    val current by rememberUpdatedState(draft)
    val pick by rememberUpdatedState(onPick)
    val label = stringResource(R.string.profile_avatar_color)
    Canvas(
        modifier = Modifier
            .size(WHEEL_SIZE)
            .semantics {
                contentDescription = label
                progressBarRangeInfo = ProgressBarRangeInfo(draft.h.toFloat(), 0f..359f)
                setProgress { value ->
                    pick(current.copy(h = value.roundToInt().coerceIn(0, 359)))
                    true
                }
            }
            .pointerInput(Unit) {
                val radius = size.width / 2f
                fun at(p: Offset) = pick(wheelPick(p.x - radius, p.y - radius, radius, current.l))
                awaitEachGesture {
                    val down = awaitFirstDown()
                    down.consume()
                    at(down.position)
                    while (true) {
                        val event = awaitPointerEvent()
                        val change = event.changes.firstOrNull { it.id == down.id } ?: break
                        if (!change.pressed) break
                        change.consume()
                        at(change.position)
                    }
                }
            },
    ) {
        val radius = size.minDimension / 2f
        val lf = draft.l / 100f
        val hues = (0..6).map { Color.hsl(it * 60f, 1f, lf) }
        // Compose's sweep starts at 3 o'clock; the prototype's conic
        // gradient (and [wheelPick]) start at 12.
        rotate(-90f) { drawCircle(Brush.sweepGradient(hues, center), radius) }
        val grey = Color.hsl(0f, 0f, lf)
        drawCircle(Brush.radialGradient(listOf(grey, grey.copy(alpha = 0f)), center, radius), radius)
        if (showHandle) {
            val r = draft.s / 100f * radius
            val a = Math.toRadians(draft.h.toDouble())
            val at = Offset(center.x + r * sin(a).toFloat(), center.y - r * cos(a).toFloat())
            val knob = 12.dp.toPx()
            drawCircle(Color.Black.copy(alpha = 0.5f), knob + 1.dp.toPx(), at)
            drawCircle(Color.hsl(draft.h.toFloat(), draft.s / 100f, lf), knob, at)
            drawCircle(Color.White, knob - 1.5.dp.toPx(), at, style = Stroke(3.dp.toPx()))
        }
    }
}

@Composable
private fun LightnessSlider(draft: AvatarColor, onChange: (Int) -> Unit) {
    val label = stringResource(R.string.profile_avatar_lightness)
    val track = Brush.horizontalGradient(
        listOf(10, 50, 90).map { Color.hsl(draft.h.toFloat(), draft.s / 100f, it / 100f) },
    )
    Box(modifier = Modifier.fillMaxWidth().height(MinDimens.touchTarget), contentAlignment = Alignment.Center) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(28.dp)
                .clip(MinShapes.sliderTrack)
                .background(track),
        )
        Slider(
            value = draft.l.toFloat(),
            onValueChange = { onChange(it.roundToInt()) },
            valueRange = AVATAR_LIGHTNESS_RANGE.first.toFloat()..AVATAR_LIGHTNESS_RANGE.last.toFloat(),
            colors = SliderDefaults.colors(
                thumbColor = Color.White,
                activeTrackColor = Color.Transparent,
                inactiveTrackColor = Color.Transparent,
            ),
            modifier = Modifier
                .fillMaxWidth()
                .semantics { contentDescription = label },
        )
    }
}
