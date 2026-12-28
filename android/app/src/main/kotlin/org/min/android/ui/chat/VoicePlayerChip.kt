// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.Canvas
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.progressBarRangeInfo
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.setProgress
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.R
import org.min.android.media.PlaybackSpeeds
import org.min.android.media.VoiceChat
import org.min.android.media.VoiceInfo
import org.min.android.media.VoiceInfos
import org.min.android.media.VoicePlayback
import org.min.android.media.VoiceSource
import org.min.android.media.durationText
import org.min.android.media.poolMax
import org.min.android.media.voiceKey
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SPEED_GROUND_ALPHA
import org.min.android.ui.components.SpeedChip
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * TASK-415: the app's one voice player (`MinApp.voicePlayback`), provided at
 * the root by `MainActivity`. `null` in previews: the bubble draws, and its
 * button does nothing.
 */
val LocalVoicePlayback = staticCompositionLocalOf<VoicePlayback?> { null }

/** The line under the wave at rest: "1:34, 324.8 KB"; just the size while the length is unknown. */
internal fun voiceRestText(durationMs: Long, sizeText: String): String =
    if (durationMs > 0) "${durationText(durationMs)}, $sizeText" else sizeText

/** The line under the wave in play: "0:41 / 1:34". */
internal fun voicePositionText(positionMs: Long, durationMs: Long): String =
    if (durationMs > 0) "${durationText(positionMs)} / ${durationText(durationMs)}" else durationText(positionMs)

/** What a voice bubble shows: one state of the board `VoiceStates`. */
internal enum class VoiceMode { Loading, Idle, Playing, Paused, Failed }

/** One frame of a voice bubble, everything the stateless [VoiceBubbleContent] needs. */
internal data class VoiceView(
    val mode: VoiceMode,
    val positionMs: Long = 0,
    val durationMs: Long = 0,
    val wave: FloatArray? = null,
    val sizeText: String,
    /** TASK-426: a voice note not heard yet ([showsUnheardDot]); a dot at rest. */
    val unheard: Boolean = false,
    /** TASK-662: the app's voice speed; its chip shows while this voice plays or is paused. */
    val speed: Float = PlaybackSpeeds.NORMAL,
)

/**
 * TASK-426: our voice note the peer has not started yet carries a dot. With
 * [receiptsOn] off no voice of ours has it: not sending is not seeing, as for
 * the read ✓✓. TASK-446: the peer's voice note the user has not started
 * carries it too, whatever [receiptsOn] says — that mark is the user's own
 * and never leaves the device.
 */
internal fun showsUnheardDot(msg: ChatMsg, receiptsOn: Boolean): Boolean =
    msg.voice && msg.heardAtMs == null && (!msg.mine || receiptsOn)

/**
 * MSGR-VOICE + TASK-415: the voice note of a bubble — the board
 * `VoiceBubble`: a round play button, the wave across the width, and under
 * it "1:34, 324.8 KB". The file name is not shown (decided 2026-10-19).
 *
 * The bubble owns no player: it reads the app-scoped [LocalVoicePlayback],
 * so a clip keeps playing when the bubble scrolls away or the activity is
 * recreated, and starting one voice stops another. Wave and length are
 * measured here from the received bytes (wave variant A — nothing new on the
 * wire) and kept in [VoiceInfos].
 *
 * [bytes] `null` with [unavailable] `false` is a clip still loading.
 * [unheard] draws the "not heard" dot at rest; [onStart] runs when the clip
 * starts from rest (TASK-426).
 */
@Composable
fun VoicePlayerChip(
    bytes: ByteArray?,
    sizeText: String,
    mine: Boolean,
    chat: VoiceChat?,
    modifier: Modifier = Modifier,
    unavailable: Boolean = false,
    unheard: Boolean = false,
    onStart: () -> Unit = {},
    messageId: String? = null,
    next: (suspend () -> VoiceSource?)? = null,
) {
    val playback = LocalVoicePlayback.current
    val started by rememberUpdatedState(onStart)
    val upNext by rememberUpdatedState(next)
    // See LINT-APP-GATE-8-ERRORS in Bubble: the rule does not understand the keyed overload.
    @Suppress("ProduceStateDoesNotAssignValue")
    val info by produceState<VoiceInfo?>(initialValue = null, bytes) {
        val clip = bytes ?: return@produceState
        val key = withContext(Dispatchers.Default) { voiceKey(clip) }
        value = VoiceInfos.cached(key) ?: VoiceInfo(key, 0, null)
        if (value?.durationMs == 0L) {
            value = VoiceInfos.measure(key, clip)
        }
    }
    val now = playback?.now?.collectAsState()?.value
    val failed = playback?.failed?.collectAsState()?.value.orEmpty()
    val measured = info
    val current = now?.takeIf { measured != null && it.isOf(measured.key, messageId) }
    val view = VoiceView(
        mode = when {
            unavailable || (measured != null && measured.key in failed) -> VoiceMode.Failed
            bytes == null || measured == null -> VoiceMode.Loading
            current == null -> VoiceMode.Idle
            current.playing -> VoiceMode.Playing
            else -> VoiceMode.Paused
        },
        positionMs = current?.positionMs ?: 0,
        durationMs = current?.durationMs?.takeIf { it > 0 } ?: measured?.durationMs ?: 0,
        wave = measured?.wave,
        sizeText = sizeText,
        unheard = unheard,
        speed = playback?.speed?.collectAsState()?.value ?: PlaybackSpeeds.NORMAL,
    )
    val title = if (mine) stringResource(R.string.voice_author_you) else chat?.name.orEmpty()
    val source = remember(measured, bytes, title, chat, messageId) {
        if (measured == null || bytes == null) {
            null
        } else {
            VoiceSource(
                measured.key,
                bytes,
                measured.durationMs,
                title,
                chat,
                onStart = { started() },
                messageId = messageId,
                // TASK-665: read when the voice starts, so a queue made later still counts.
                next = { upNext?.invoke() },
            )
        }
    }
    VoiceBubbleContent(
        view = view,
        mine = mine,
        onToggle = { source?.let { playback?.toggle(it) } },
        onSeek = { f -> source?.let { playback?.seek(it, f) } },
        onSpeed = { playback?.cycleSpeed() },
        modifier = modifier,
    )
}

/** The voice bubble's look, without a player: previews and tests draw it directly. */
@Composable
internal fun VoiceBubbleContent(
    view: VoiceView,
    mine: Boolean,
    onToggle: () -> Unit,
    onSeek: (Float) -> Unit,
    modifier: Modifier = Modifier,
    onSpeed: () -> Unit = {},
    scrubPreview: Float? = null,
) {
    val played = if (mine) MaterialTheme.minColors.bubbleMeInk else MaterialTheme.colorScheme.primary
    val rest = if (mine) played.copy(alpha = 0.30f) else MaterialTheme.minColors.text2.copy(alpha = 0.35f)
    val ink = if (mine) MaterialTheme.minColors.bubbleMe else MaterialTheme.colorScheme.onPrimary
    val meta = if (mine) MaterialTheme.minColors.bubbleMeMeta else MaterialTheme.minColors.text2
    val errInk = if (mine) MaterialTheme.minColors.bubbleMeErrInk else MaterialTheme.colorScheme.error
    val muted = view.mode == VoiceMode.Loading || view.mode == VoiceMode.Failed
    var scrub by remember { mutableStateOf(scrubPreview) }
    val progress = scrub ?: if (view.durationMs > 0) {
        (view.positionMs.toFloat() / view.durationMs).coerceIn(0f, 1f)
    } else {
        0f
    }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
        modifier = modifier.width(VOICE_WIDTH),
    ) {
        VoiceButton(view.mode, played, rest, ink, errInk, onToggle)
        Column(
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s4),
            modifier = Modifier.weight(1f),
        ) {
            val seekCd = stringResource(R.string.voice_seek)
            val posText = stringResource(
                R.string.voice_position,
                durationText((progress * view.durationMs).toLong()),
                durationText(view.durationMs),
            )
            Waveform(
                wave = view.wave,
                progress = if (muted) 0f else progress,
                played = played,
                rest = rest,
                thumb = scrub != null,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(WAVE_HEIGHT)
                    .then(
                        if (muted) {
                            Modifier
                        } else {
                            Modifier
                                .semantics {
                                    contentDescription = seekCd
                                    stateDescription = posText
                                    progressBarRangeInfo = ProgressBarRangeInfo(progress, 0f..1f)
                                    setProgress { f ->
                                        onSeek(f)
                                        true
                                    }
                                }
                                .pointerInput(onSeek) {
                                    detectTapGestures { onSeek(it.x / size.width) }
                                }
                                .pointerInput(onSeek) {
                                    detectHorizontalDragGestures(
                                        onDragStart = { scrub = (it.x / size.width).coerceIn(0f, 1f) },
                                        onDragEnd = {
                                            scrub?.let(onSeek)
                                            scrub = null
                                        },
                                        onDragCancel = { scrub = null },
                                    ) { change, _ ->
                                        scrub = (change.position.x / size.width).coerceIn(0f, 1f)
                                    }
                                }
                        },
                    ),
            )
            val text = when (view.mode) {
                VoiceMode.Loading -> stringResource(R.string.voice_loading, view.sizeText)
                VoiceMode.Failed -> stringResource(R.string.voice_failed)
                VoiceMode.Idle -> voiceRestText(view.durationMs, view.sizeText)
                VoiceMode.Playing, VoiceMode.Paused ->
                    voicePositionText((progress * view.durationMs).toLong(), view.durationMs)
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = text,
                    color = when {
                        view.mode == VoiceMode.Failed -> errInk
                        scrub != null -> played
                        else -> meta
                    },
                    fontWeight = if (scrub != null) FontWeight.SemiBold else null,
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 1,
                )
                // TASK-426, board `VoiceBubble`: the dot right after the meta text, at rest only.
                if (view.unheard && view.mode == VoiceMode.Idle) {
                    val unheardCd = stringResource(R.string.voice_unheard)
                    Box(
                        Modifier
                            .size(UNHEARD_DOT)
                            .background(played, CircleShape)
                            .semantics { contentDescription = unheardCd },
                    )
                }
                if (view.mode == VoiceMode.Playing || view.mode == VoiceMode.Paused) {
                    Spacer(Modifier.weight(1f))
                    VoiceSpeedChip(view.speed, played, meta, onSpeed)
                }
            }
        }
    }
}

/**
 * TASK-662: the voice speed at the end of the meta line, as in Telegram: in
 * the meta colour at 1×, in the played colour when faster. The line keeps its
 * height — the pill is no taller than the text beside it.
 */
@Composable
private fun VoiceSpeedChip(speed: Float, played: Color, meta: Color, onSpeed: () -> Unit) {
    val ink = if (speed == PlaybackSpeeds.NORMAL) meta else played
    SpeedChip(
        speed = speed,
        ink = ink,
        ground = ink.copy(alpha = SPEED_GROUND_ALPHA),
        onClickLabel = stringResource(R.string.playback_speed_change),
        onClick = onSpeed,
        fullTarget = false,
    )
}

@Composable
private fun VoiceButton(
    mode: VoiceMode,
    played: Color,
    rest: Color,
    ink: Color,
    errInk: Color,
    onToggle: () -> Unit,
) {
    val cd = stringResource(
        when (mode) {
            VoiceMode.Playing -> R.string.voice_pause
            VoiceMode.Loading -> R.string.voice_loading_cd
            VoiceMode.Failed -> R.string.voice_failed
            VoiceMode.Idle, VoiceMode.Paused -> R.string.voice_play
        },
    )
    val muted = mode == VoiceMode.Loading || mode == VoiceMode.Failed
    Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
            .size(BUTTON_SIZE)
            .clip(CircleShape)
            .background(if (muted) rest else played)
            .clickable(enabled = !muted, role = Role.Button, onClick = onToggle)
            .semantics { contentDescription = cd },
    ) {
        when (mode) {
            VoiceMode.Loading -> CircularProgressIndicator(
                color = played,
                trackColor = rest,
                strokeWidth = 3.dp,
                modifier = Modifier.size(26.dp),
            )
            VoiceMode.Failed -> Icon(
                MinIcons.Warning,
                contentDescription = null,
                tint = errInk,
                modifier = Modifier.size(22.dp),
            )
            VoiceMode.Playing -> Icon(
                MinIcons.PauseSolid,
                contentDescription = null,
                tint = ink,
                modifier = Modifier.size(20.dp),
            )
            VoiceMode.Idle, VoiceMode.Paused -> Icon(
                MinIcons.PlaySolid,
                contentDescription = null,
                tint = ink,
                // The triangle's optical centre is right of its box.
                modifier = Modifier.padding(start = MinSpacing.s4).size(20.dp),
            )
        }
    }
}

/**
 * Bars of the wave, the played part in [played]; a voice without a measured
 * wave draws flat bars (board `VoiceStates`, "No waveform data").
 */
@Composable
private fun Waveform(
    wave: FloatArray?,
    progress: Float,
    played: Color,
    rest: Color,
    thumb: Boolean,
    modifier: Modifier = Modifier,
) {
    Canvas(modifier) {
        val bar = BAR_WIDTH.toPx()
        val step = bar + BAR_GAP.toPx()
        val count = ((size.width + BAR_GAP.toPx()) / step).toInt().coerceAtLeast(1)
        val levels = wave?.let { poolMax(it, count) }
        val minH = BAR_MIN.toPx()
        val span = size.height - minH - 4.dp.toPx()
        val radius = CornerRadius(bar / 2, bar / 2)
        for (i in 0 until count) {
            val h = minH + span * (levels?.get(i) ?: 0f)
            val on = (i + 0.5f) / count <= progress
            drawRoundRect(
                color = if (on) played else rest,
                topLeft = Offset(i * step, (size.height - h) / 2),
                size = Size(bar, h),
                cornerRadius = radius,
            )
        }
        if (thumb) {
            drawCircle(
                color = played,
                radius = THUMB_RADIUS.toPx(),
                center = Offset(progress * size.width, size.height / 2),
            )
        }
    }
}

/**
 * The voice part of a bubble: bytes from the live event or loaded lazily
 * from history (PROD-ANDROID-ATTACH-RAM — only bubbles on screen hold them).
 * A row whose bytes cannot be loaded says it cannot be played, instead of
 * falling back to a file chip with the generated name.
 */
@Composable
internal fun VoiceAttachment(
    msg: ChatMsg,
    sizeText: String,
    loadAttachment: (suspend () -> uniffi.min_ffi.AttachmentBlob?)?,
    chat: VoiceChat?,
    modifier: Modifier = Modifier,
    unheard: Boolean = false,
    onStart: () -> Unit = {},
    queue: ChatVoiceQueue? = null,
) {
    // See LINT-APP-GATE-8-ERRORS in Bubble: the rule does not understand the keyed overload.
    @Suppress("ProduceStateDoesNotAssignValue")
    val loaded = if (msg.fileBytes != null) {
        Result.success(msg.fileBytes)
    } else {
        produceState<Result<ByteArray?>?>(initialValue = null, key1 = msg.id) {
            value = runCatching { loadAttachment?.invoke()?.fileBytes }
        }.value
    }
    val bytes = loaded?.getOrNull()
    VoicePlayerChip(
        bytes = bytes,
        sizeText = sizeText,
        mine = msg.mine,
        chat = chat,
        unavailable = loaded != null && bytes == null,
        unheard = unheard,
        onStart = onStart,
        modifier = modifier,
        messageId = msg.voiceRow(),
        next = queue?.let { q -> { q.after(msg.id) } },
    )
}

// Board `VoiceBubble`: a 268 dp bubble less its padding; the 44 dp button.
private val VOICE_WIDTH = 248.dp
private val BUTTON_SIZE = 44.dp
private val WAVE_HEIGHT = 28.dp
private val BAR_WIDTH = 3.dp
private val BAR_GAP = 2.dp
private val BAR_MIN = 4.dp
private val THUMB_RADIUS = 7.dp
private val UNHEARD_DOT = 6.dp

private val PREVIEW_WAVE = FloatArray(64) { i ->
    val x = i / 63f
    (0.25f + 0.75f * kotlin.math.abs(kotlin.math.sin(x * 19f) * kotlin.math.sin(x * 3.1f + 0.4f)))
}

@Composable
private fun PreviewVoice(view: VoiceView, mine: Boolean, scrub: Float? = null) {
    val bg = if (mine) MaterialTheme.minColors.bubbleMe else MaterialTheme.minColors.bubbleThem
    val shape = if (mine) MinShapes.bubbleMine else MinShapes.bubbleTheirs
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s2),
        contentAlignment = if (mine) Alignment.CenterEnd else Alignment.CenterStart,
    ) {
        VoiceBubbleContent(
            view = view,
            mine = mine,
            onToggle = {},
            onSeek = {},
            scrubPreview = scrub,
            modifier = Modifier
                .background(bg, shape)
                .padding(start = MinSpacing.s8, end = MinSpacing.s12, top = MinSpacing.s8, bottom = MinSpacing.s8),
        )
    }
}

@MinPreviews
@Composable
private fun VoiceStatesPreview() {
    MinPreviewSurface {
        Column(modifier = Modifier.padding(vertical = MinSpacing.s8), verticalArrangement = Arrangement.spacedBy(MinSpacing.s4)) {
            val size = "324.8 KB"
            PreviewVoice(VoiceView(VoiceMode.Idle, durationMs = 94_000, wave = PREVIEW_WAVE, sizeText = size), mine = false)
            PreviewVoice(
                VoiceView(VoiceMode.Playing, positionMs = 41_000, durationMs = 94_000, wave = PREVIEW_WAVE, sizeText = size),
                mine = false,
            )
            PreviewVoice(
                VoiceView(VoiceMode.Playing, positionMs = 41_000, durationMs = 94_000, wave = PREVIEW_WAVE, sizeText = size),
                mine = false,
                scrub = 0.62f,
            )
            PreviewVoice(VoiceView(VoiceMode.Loading, wave = null, sizeText = size), mine = false)
            PreviewVoice(VoiceView(VoiceMode.Failed, wave = null, sizeText = size), mine = false)
            PreviewVoice(
                VoiceView(VoiceMode.Idle, durationMs = 27_000, wave = PREVIEW_WAVE, sizeText = "92.4 KB", unheard = true),
                mine = true,
            )
            PreviewVoice(
                VoiceView(VoiceMode.Paused, positionMs = 8_000, durationMs = 27_000, wave = PREVIEW_WAVE, sizeText = "92.4 KB"),
                mine = true,
            )
            PreviewVoice(
                VoiceView(
                    VoiceMode.Playing,
                    positionMs = 8_000,
                    durationMs = 27_000,
                    wave = PREVIEW_WAVE,
                    sizeText = "92.4 KB",
                    speed = 1.5f,
                ),
                mine = true,
            )
            PreviewVoice(VoiceView(VoiceMode.Idle, durationMs = 94_000, wave = null, sizeText = size), mine = false)
        }
    }
}
