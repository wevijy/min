// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.waitForUpOrCancellation
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.systemGestureExclusion
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.PointerInputScope
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.kyant.backdrop.Backdrop
import kotlinx.coroutines.delay
import org.min.android.R
import org.min.android.media.durationText
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.glassInk
import org.min.android.ui.components.glassPanel
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinGlass
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.theme.MinSpacing

/** How often the bar reads the clock and the microphone level while recording. */
private const val VOICE_TICK_MS = 100L

/** How long a [VoiceTip] stays over the mic. */
private const val VOICE_TIP_MS = 3_000L

/** The mic under a holding finger: 40 dp grows to 64 dp. */
private const val MIC_HOLD_SCALE = 1.6f

/** The round mic and send button inside its 48 dp target. */
private val MIC_SIZE = 40.dp

/** Between the top of the input bar and the lock or the tip above it. */
private val ABOVE_GAP = MinSpacing.s8

private val WAVE_HEIGHT = 24.dp
private val WAVE_BAR = 3.dp
private val WAVE_GAP = 2.dp
private val WAVE_MIN = 3.dp
private val REC_DOT = 8.dp

/**
 * TASK-670: what runs beside a recording: its clock, the tip's timeout,
 * and Back. Back works and loses nothing unasked (the old dialog's TASK-190
 * rule): held, it drops the note as a slide left would; locked, it asks
 * first, Telegram's way, and «Keep recording» goes on.
 */
@Composable
internal fun VoiceHoldEffects(voice: VoiceHold) {
    val recording = voice.phase != VoiceHoldPhase.Idle
    LaunchedEffect(recording) {
        while (voice.phase != VoiceHoldPhase.Idle) {
            voice.tick()
            delay(VOICE_TICK_MS)
        }
    }
    var askDrop by remember { mutableStateOf(false) }
    BackHandler(enabled = recording) {
        if (voice.phase == VoiceHoldPhase.Locked) askDrop = true else voice.drop()
    }
    // The limit sent the note while the question was up: nothing left to ask.
    LaunchedEffect(voice.phase) {
        if (voice.phase != VoiceHoldPhase.Locked) askDrop = false
    }
    if (askDrop) {
        MinDialog(
            onDismissRequest = { askDrop = false },
            title = { Text(stringResource(R.string.voice_drop_title)) },
            confirmButton = {
                DialogPrimaryButton(
                    onClick = {
                        askDrop = false
                        voice.drop()
                    },
                    stop = true,
                ) { Text(stringResource(R.string.voice_record_delete)) }
            },
            dismissButton = {
                DialogGhostButton(onClick = { askDrop = false }) {
                    Text(stringResource(R.string.voice_keep_recording))
                }
            },
        )
    }
    val tip = voice.tip
    LaunchedEffect(tip) {
        if (tip == null) return@LaunchedEffect
        delay(VOICE_TIP_MS)
        voice.clearTip()
    }
}

/**
 * TASK-670: the mic of the input bar, which records while held. It grows
 * under the finger and follows it toward cancel or lock; once locked it is
 * the «Send» button. TalkBack's double tap records hands-free at once.
 *
 * The mic sits at the end edge, where a swipe from the edge is the system's
 * Back: [systemGestureExclusion] keeps a press that starts on the mic for the
 * recording (TASK-656 leaves the edge to the system everywhere else).
 */
@Composable
internal fun VoiceMicButton(voice: VoiceHold, modifier: Modifier = Modifier) {
    val locked = voice.phase == VoiceHoldPhase.Locked
    val scale by animateFloatAsState(
        if (voice.phase == VoiceHoldPhase.Holding) MIC_HOLD_SCALE else 1f,
        MinMotion.state(),
        label = "micScale",
    )
    val density = LocalDensity.current
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    val cancelPx = with(density) { VOICE_CANCEL_DRAG.toPx() }
    val lockPx = with(density) { VOICE_LOCK_DRAG.toPx() }
    val label = stringResource(if (locked) R.string.voice_record_send else R.string.chat_voice_cd)
    Box(
        modifier
            .size(MinDimens.touchTarget)
            .systemGestureExclusion()
            .semantics {
                contentDescription = label
                role = Role.Button
                onClick {
                    if (voice.phase == VoiceHoldPhase.Locked) voice.send() else voice.startLocked()
                    true
                }
            }
            .pointerInput(voice, rtl, cancelPx, lockPx) { holdToRecord(voice, rtl, cancelPx, lockPx) },
        contentAlignment = Alignment.Center,
    ) {
        Box(
            Modifier
                .graphicsLayer {
                    val toStart = voice.cancelPull.coerceAtMost(1f) * cancelPx
                    translationX = if (rtl) toStart else -toStart
                    translationY = -voice.lockPull.coerceAtMost(1f) * lockPx
                    scaleX = scale
                    scaleY = scale
                }
                .size(MIC_SIZE)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.primary),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                if (locked) MinIcons.Send else MinIcons.Mic,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onPrimary,
                modifier = Modifier.size(18.dp),
            )
        }
    }
}

/**
 * Down presses, moves pull toward cancel and lock, up releases. A locked
 * note's button takes a tap as «Send». A touch taken away mid-hold drops
 * the note: neither sent nor left recording.
 */
private suspend fun PointerInputScope.holdToRecord(voice: VoiceHold, rtl: Boolean, cancelPx: Float, lockPx: Float) =
    awaitEachGesture {
        val down = awaitFirstDown()
        down.consume()
        if (voice.phase == VoiceHoldPhase.Locked) {
            waitForUpOrCancellation()?.let {
                it.consume()
                voice.send()
            }
            return@awaitEachGesture
        }
        voice.press()
        if (voice.phase != VoiceHoldPhase.Holding) return@awaitEachGesture
        var lifted = false
        try {
            while (true) {
                val change = awaitPointerEvent().changes.firstOrNull { it.id == down.id } ?: break
                if (!change.pressed) {
                    // A real lift arrives unconsumed. When the system takes the
                    // touch away (its Back gesture, a call), Compose makes up a
                    // lift that repeats the last change, consumed already: that
                    // one drops the note instead of sending it.
                    if (change.isConsumed) {
                        voice.drop()
                    } else {
                        change.consume()
                        voice.release()
                    }
                    lifted = true
                    break
                }
                change.consume()
                val moved = change.position - down.position
                val toStart = if (rtl) moved.x else -moved.x
                voice.drag(toStart / cancelPx, -moved.y / lockPx)
            }
        } finally {
            if (!lifted && voice.phase == VoiceHoldPhase.Holding) voice.drop()
        }
    }

/**
 * TASK-670: the inside of the glass input bar while a note records: the red
 * dot and the time, the live wave, and either the way to cancel (held) or
 * «Delete» (locked).
 */
@Composable
internal fun VoiceRecordingPanel(voice: VoiceHold, glass: MinGlass, modifier: Modifier = Modifier) {
    val locked = voice.phase == VoiceHoldPhase.Locked
    Row(modifier, verticalAlignment = Alignment.CenterVertically) {
        if (locked) {
            IconButton(onClick = voice::drop) {
                Icon(MinIcons.Trash, stringResource(R.string.voice_record_delete), tint = glass.ink2)
            }
        } else {
            Spacer(Modifier.width(MinSpacing.s12))
        }
        Box(Modifier.size(REC_DOT).clip(CircleShape).background(MaterialTheme.colorScheme.error))
        Spacer(Modifier.width(MinSpacing.s8))
        Text(
            durationText(voice.elapsedMs),
            style = MaterialTheme.typography.bodyLarge,
            color = glass.ink,
            maxLines = 1,
        )
        Spacer(Modifier.width(MinSpacing.s12))
        // The wave and the way to cancel slide out ahead of the finger, as far
        // as the mic follows it, and fade on the way to the cancel.
        val cancelPx = with(LocalDensity.current) { VOICE_CANCEL_DRAG.toPx() }
        val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
        Row(
            Modifier
                .weight(1f)
                .clipToBounds()
                .graphicsLayer {
                    val pull = voice.cancelPull.coerceIn(0f, 1f)
                    alpha = 1f - pull
                    translationX = if (rtl) pull * cancelPx else -pull * cancelPx
                },
            verticalAlignment = Alignment.CenterVertically,
        ) {
            LiveWave(voice.levels, glass.ink2, Modifier.weight(1f).height(WAVE_HEIGHT))
            if (!locked) {
                Spacer(Modifier.width(MinSpacing.s8))
                Text(
                    stringResource(R.string.voice_slide_cancel),
                    style = MaterialTheme.typography.bodyMedium,
                    color = glass.ink2,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        // Clear of the held mic, which grows past its slot.
        Spacer(Modifier.width(if (locked) MinSpacing.s8 else MinSpacing.s20))
    }
}

/** The microphone's levels as bars, newest at the end edge. */
@Composable
private fun LiveWave(levels: List<Float>, color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier) {
        val bar = WAVE_BAR.toPx()
        val step = bar + WAVE_GAP.toPx()
        val count = ((size.width + WAVE_GAP.toPx()) / step).toInt().coerceAtLeast(1)
        val minH = WAVE_MIN.toPx()
        val radius = CornerRadius(bar / 2, bar / 2)
        val shown = levels.takeLast(count)
        val first = count - shown.size
        for (i in 0 until count) {
            val level = if (i >= first) shown[i - first] else 0f
            val h = minH + (size.height - minH) * level
            drawRoundRect(
                color = color,
                topLeft = Offset(i * step, (size.height - h) / 2),
                size = Size(bar, h),
                cornerRadius = radius,
            )
        }
    }
}

/**
 * TASK-670: what floats above the mic. While held, the lock to slide up to;
 * after a press that recorded nothing, the [VoiceTip]. Takes no room in the
 * bar: it is drawn above its spot, which [ChatInputBar] puts over the mic.
 */
@Composable
internal fun VoiceAboveMic(voice: VoiceHold, glass: MinGlass, backdrop: Backdrop?, modifier: Modifier = Modifier) {
    val gap = with(LocalDensity.current) { ABOVE_GAP.roundToPx() }
    Box(modifier.floatAbove(gap, endAligned = false)) {
        AnimatedVisibility(
            visible = voice.phase == VoiceHoldPhase.Holding,
            enter = MinMotion.enter(),
            exit = MinMotion.exit(),
        ) {
            Column(
                Modifier
                    .glassPanel(glass, backdrop, CircleShape)
                    .glassInk(glass, backdrop)
                    .padding(horizontal = MinSpacing.s8, vertical = MinSpacing.s12),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Icon(MinIcons.Lock, contentDescription = null, tint = glass.ink2, modifier = Modifier.size(20.dp))
                Spacer(Modifier.height(MinSpacing.s4))
                Icon(
                    MinIcons.Chevron,
                    contentDescription = null,
                    tint = glass.ink2,
                    modifier = Modifier.size(16.dp).rotate(-90f),
                )
            }
        }
    }
}

/** TASK-670: the [VoiceTip] over the end of the bar, ending where the bar ends. */
@Composable
internal fun VoiceTipBubble(voice: VoiceHold, glass: MinGlass, backdrop: Backdrop?, modifier: Modifier = Modifier) {
    val gap = with(LocalDensity.current) { ABOVE_GAP.roundToPx() }
    val tip = voice.tip
    // The last tip stays drawn while it fades out.
    val shown = remember { arrayOfNulls<VoiceTip>(1) }
    if (tip != null) shown[0] = tip
    Box(modifier.floatAbove(gap, endAligned = true)) {
        AnimatedVisibility(visible = tip != null, enter = MinMotion.enter(), exit = MinMotion.exit()) {
            Text(
                stringResource(tipText(shown[0] ?: VoiceTip.HoldToRecord)),
                style = MaterialTheme.typography.bodyMedium,
                color = glass.ink,
                modifier = Modifier
                    .widthIn(max = TIP_MAX_WIDTH)
                    .glassPanel(glass, backdrop, CircleShape)
                    .glassInk(glass, backdrop)
                    .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
            )
        }
    }
}

private fun tipText(tip: VoiceTip): Int = when (tip) {
    VoiceTip.HoldToRecord -> R.string.voice_hold_tip
    VoiceTip.NoPermission -> R.string.voice_record_perm_denied
    VoiceTip.MicBusy -> R.string.voice_record_start_failed
    VoiceTip.NothingRecorded -> R.string.voice_record_empty
}

/**
 * Takes no room: the content is drawn above the spot this sits on, [gap]
 * px over it, centred on the spot or ending at it ([endAligned]).
 */
private fun Modifier.floatAbove(gap: Int, endAligned: Boolean): Modifier = layout { measurable, constraints ->
    val p = measurable.measure(constraints.copy(minWidth = 0, minHeight = 0))
    layout(0, 0) {
        val x = if (endAligned) -p.width else -p.width / 2
        p.placeRelative(x, -p.height - gap)
    }
}

/** The widest a tip grows before it wraps. */
private val TIP_MAX_WIDTH: Dp = 260.dp
