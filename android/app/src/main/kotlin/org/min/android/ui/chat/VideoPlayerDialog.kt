// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.annotation.OptIn
import org.min.android.ui.theme.MinSpacing
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Canvas
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Paint
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.layout
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.media3.common.PlaybackException
import androidx.media3.common.Player
import androidx.media3.common.util.UnstableApi
import androidx.media3.ui.compose.ContentFrame
import androidx.media3.ui.compose.SURFACE_TYPE_TEXTURE_VIEW
import androidx.media3.ui.compose.state.PlayPauseButtonState
import androidx.media3.ui.compose.state.rememberPlayPauseButtonState
import androidx.media3.ui.compose.state.rememberProgressStateWithTickInterval
import org.min.android.R
import org.min.android.media.MediaOrigin
import org.min.android.media.OpenVideo
import org.min.android.media.PlaybackSpeeds
import org.min.android.media.SeekFrames
import org.min.android.media.durationText
import org.min.android.media.seekFrameTimeMs
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SpeedChip
import org.min.android.ui.components.glassPanel
import org.min.android.ui.components.speedLabel
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minGlass
import org.min.android.ui.theme.viewerAccent
import org.min.android.ui.theme.ViewerGround
import org.min.android.ui.theme.ViewerInk
import org.min.android.ui.theme.ViewerInk2
import org.min.android.ui.theme.ViewerPlayGround
import org.min.android.ui.theme.ViewerPlayRim
import org.min.android.ui.theme.ViewerScrim
import org.min.android.ui.theme.ViewerTrack
import timber.log.Timber
import kotlin.math.roundToInt

/**
 * TASK-335 / TASK-415: the in-app player, full screen (board `VideoPlayer`):
 * the sender and the time with share and save above, a big play button
 * while paused, and below a seek bar, play/pause, "0:41 / 2:15" and the
 * file's size. A tap on the video hides or shows the panels, and they go
 * by themselves while it plays ([PlayerPanels], TASK-444). The player
 * belongs to `MediaViewer` — it survives rotation
 * and is released by closing, the app lock or logout, not by this
 * composition. A video Media3 cannot play calls [onUnplayable].
 * TASK-662: [speed] is the viewer's video speed, [onSpeed] picks another.
 * TASK-664: [onPictureInPicture] sends the video to the picture-in-picture
 * window; `null` where the device has none. [onVideoFrame] gets where the
 * video is drawn, for the window's opening animation.
 */
@OptIn(UnstableApi::class)
@Composable
fun VideoPlayerDialog(
    open: OpenVideo,
    onClose: () -> Unit,
    onUnplayable: () -> Unit,
    onShare: () -> Unit,
    onSave: () -> Unit,
    speed: Float,
    onSpeed: (Float) -> Unit,
    onPictureInPicture: (() -> Unit)? = null,
    onVideoFrame: ((android.graphics.Rect) -> Unit)? = null,
) {
    val player = open.handle.player ?: return
    val unplayable by rememberUpdatedState(onUnplayable)
    DisposableEffect(player) {
        val listener = object : Player.Listener {
            override fun onPlayerError(error: PlaybackException) {
                Timber.w(error, "video playback failed: code %d", error.errorCode)
                unplayable()
            }
        }
        player.addListener(listener)
        onDispose { player.removeListener(listener) }
    }
    Dialog(
        onDismissRequest = onClose,
        // Edge to edge under hidden bars (`ImmersiveSystemBars`); the panels
        // keep clear of a cutout themselves (`viewerInsets`).
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        ImmersiveSystemBars()
        val playPause = rememberPlayPauseButtonState(player)
        val panels = remember(player) { PlayerPanels() }
        LaunchedEffect(panels) { panels.follow { !playPause.showPlay } }
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(ViewerGround)
                .pointerInput(panels) { detectTapGestures(onTap = { panels.tap() }) },
        ) {
            // TASK-444: a TextureView, drawn inside the dialog's window. A
            // SurfaceView punches through it, and on the Redmi (Android 11)
            // the chat under the player showed around the video.
            ContentFrame(
                player,
                Modifier
                    .fillMaxSize()
                    .align(Alignment.Center)
                    .onGloballyPositioned { coords ->
                        onVideoFrame?.let { report ->
                            val b = coords.boundsInWindow()
                            report(android.graphics.Rect(b.left.roundToInt(), b.top.roundToInt(), b.right.roundToInt(), b.bottom.roundToInt()))
                        }
                    },
                surfaceType = SURFACE_TYPE_TEXTURE_VIEW,
            )
            val enter = fadeIn(MinMotion.state())
            val exit = fadeOut(MinMotion.state())
            AnimatedVisibility(panels.shown, enter = enter, exit = exit, modifier = Modifier.align(Alignment.TopCenter)) {
                ViewerTopBar(open.origin, stringResource(R.string.video_close), onClose) {
                    onPictureInPicture?.let {
                        ViewerIconButton(MinIcons.PictureInPicture, stringResource(R.string.video_picture_in_picture), it)
                    }
                    ViewerIconButton(MinIcons.Share, stringResource(R.string.file_share), onShare)
                    ViewerIconButton(MinIcons.Download, stringResource(R.string.file_save), onSave)
                }
            }
            AnimatedVisibility(
                panels.shown && playPause.showPlay,
                enter = enter,
                exit = exit,
                modifier = Modifier.align(Alignment.Center),
            ) {
                BigPlayButton(playPause::onClick, playPause.isEnabled, Modifier)
            }
            AnimatedVisibility(panels.shown, enter = enter, exit = exit, modifier = Modifier.align(Alignment.BottomCenter)) {
                PlayerControls(
                    player,
                    playPause,
                    sizeText = humanSize(LocalContext.current, open.video.size),
                    speed = speed,
                    onSpeed = onSpeed,
                    onTouched = panels::touched,
                    frames = open.handle.seekFrames,
                    modifier = Modifier,
                )
            }
        }
    }
}

/** The board's 72 dp play button in the middle of a paused video. */
@Composable
private fun BigPlayButton(onClick: () -> Unit, enabled: Boolean, modifier: Modifier) {
    IconButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .size(72.dp)
            .background(ViewerPlayGround, CircleShape)
            .border(1.dp, ViewerPlayRim, CircleShape),
    ) {
        Icon(
            MinIcons.PlaySolid,
            stringResource(R.string.video_play),
            tint = ViewerInk,
            modifier = Modifier.size(30.dp).padding(start = MinSpacing.s4),
        )
    }
}

/** [VideoControls] fed by the player's own state holders. */
@OptIn(UnstableApi::class)
@Composable
private fun PlayerControls(
    player: Player,
    playPause: PlayPauseButtonState,
    sizeText: String,
    speed: Float,
    onSpeed: (Float) -> Unit,
    onTouched: () -> Unit,
    frames: SeekFrames?,
    modifier: Modifier,
) {
    val progress = rememberProgressStateWithTickInterval(player, PROGRESS_TICK_MS)
    val frameAt: (suspend (Long) -> ImageBitmap?)? = remember(frames) {
        frames?.let { f -> { atMs -> f.frameAt(atMs)?.asImageBitmap() } }
    }
    VideoControls(
        showPlay = playPause.showPlay,
        playEnabled = playPause.isEnabled,
        onPlayPause = playPause::onClick,
        positionMs = progress.currentPositionMs,
        durationMs = progress.durationMs.coerceAtLeast(0L),
        sizeText = sizeText,
        onSeek = player::seekTo,
        speed = speed,
        onSpeed = onSpeed,
        onTouched = onTouched,
        modifier = modifier,
        frameAt = frameAt,
    )
}

/**
 * The seek bar, then play/pause, the position over the length, the speed
 * and the size. TASK-662: the speed pill opens [VideoSpeedOptions] above the
 * seek bar; a pick closes it. TASK-663: while the thumb is dragged,
 * [frameAt] gives the frame shown above it ([SeekFramePreview]).
 */
@kotlin.OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun VideoControls(
    showPlay: Boolean,
    playEnabled: Boolean,
    onPlayPause: () -> Unit,
    positionMs: Long,
    durationMs: Long,
    sizeText: String,
    onSeek: (Long) -> Unit,
    speed: Float,
    onSpeed: (Float) -> Unit,
    onTouched: () -> Unit,
    modifier: Modifier,
    speedsOpen: Boolean = false,
    frameAt: (suspend (Long) -> ImageBitmap?)? = null,
    draggedAt: Float? = null,
) {
    var dragged by remember { mutableStateOf(draggedAt) }
    var choosing by remember { mutableStateOf(speedsOpen) }
    val fraction = if (durationMs > 0) positionMs.toFloat() / durationMs else 0f
    val shownMs = dragged?.let { (it * durationMs).toLong() } ?: positionMs
    val seekLabel = stringResource(R.string.video_seek)
    val accent = viewerAccent()
    Column(
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s4),
        modifier = modifier
            .fillMaxWidth()
            .background(ViewerScrim)
            .windowInsetsPadding(viewerInsets(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal))
            .padding(start = MinSpacing.s12, end = MinSpacing.s12, top = MinSpacing.s12, bottom = MinSpacing.s20),
    ) {
        AnimatedVisibility(
            choosing,
            enter = MinMotion.enter(),
            exit = MinMotion.exit(),
            modifier = Modifier.align(Alignment.End),
        ) {
            VideoSpeedOptions(speed) {
                onSpeed(it)
                choosing = false
                onTouched()
            }
        }
        Box(Modifier.fillMaxWidth().padding(horizontal = MinSpacing.s8)) {
            Slider(
                value = (dragged ?: fraction).coerceIn(0f, 1f),
                onValueChange = {
                    dragged = it
                    onTouched()
                },
                onValueChangeFinished = {
                    dragged?.let { onSeek((it * durationMs).toLong()) }
                    dragged = null
                },
                enabled = durationMs > 0,
                thumb = { Box(Modifier.size(SEEK_THUMB).background(accent, CircleShape)) },
                track = { state ->
                    Box(Modifier.fillMaxWidth().height(4.dp).background(ViewerTrack, CircleShape)) {
                        Box(
                            Modifier
                                .fillMaxWidth(state.value.coerceIn(0f, 1f))
                                .fillMaxHeight()
                                .background(accent, CircleShape),
                        )
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .semantics { contentDescription = seekLabel },
            )
            val at = dragged
            if (at != null && frameAt != null) SeekFramePreview(frameAt, at, durationMs)
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onPlayPause, enabled = playEnabled) {
                Icon(
                    if (showPlay) MinIcons.PlaySolid else MinIcons.PauseSolid,
                    stringResource(if (showPlay) R.string.video_play else R.string.video_pause),
                    tint = ViewerInk,
                    modifier = Modifier.size(22.dp),
                )
            }
            Text(
                stringResource(R.string.video_position, durationText(shownMs), durationText(durationMs)),
                color = ViewerInk,
                style = MaterialTheme.typography.bodySmall,
            )
            Spacer(Modifier.weight(1f))
            SpeedChip(
                speed = speed,
                ink = ViewerInk,
                ground = ViewerTrack,
                onClickLabel = stringResource(R.string.playback_speed_choose),
                onClick = {
                    choosing = !choosing
                    onTouched()
                },
                modifier = Modifier.padding(end = MinSpacing.s4),
            )
            Text(
                sizeText,
                color = ViewerInk2,
                style = MaterialTheme.typography.labelMedium,
                modifier = Modifier.padding(end = MinSpacing.s8),
            )
        }
    }
}

/**
 * TASK-662: the video speeds on a glass capsule (TASK-644's glass; over the
 * video there is nothing it can blur, so it is the glass's dark backing). The
 * chosen one is in the accent; each is a radio button for TalkBack.
 */
@Composable
private fun VideoSpeedOptions(speed: Float, onPick: (Float) -> Unit) {
    val accent = viewerAccent()
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .padding(bottom = MinSpacing.s4)
            .glassPanel(minGlass(dark = true), backdrop = null, shape = MinShapes.tabBar)
            .padding(horizontal = MinSpacing.s4)
            .selectableGroup(),
    ) {
        PlaybackSpeeds.VIDEO.forEach { option ->
            val chosen = option == speed
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .selectable(selected = chosen, role = Role.RadioButton, onClick = { onPick(option) })
                    .padding(horizontal = MinSpacing.s8),
            ) {
                Text(
                    speedLabel(option),
                    color = if (chosen) accent else ViewerInk2,
                    fontWeight = if (chosen) FontWeight.SemiBold else null,
                    style = MaterialTheme.typography.labelLarge,
                    maxLines = 1,
                )
            }
        }
    }
}

/**
 * TASK-663: the frame at the dragged thumb, floating just above it. It keeps
 * the last frame while the next decodes, and shows nothing until the first
 * is there, so a quick tap on the bar flashes no empty box. Decorative for
 * TalkBack: the position is read from the bar and the time beside it.
 */
@Composable
private fun SeekFramePreview(frameAt: suspend (Long) -> ImageBitmap?, fraction: Float, durationMs: Long) {
    val atMs = seekFrameTimeMs(fraction, durationMs) ?: return
    var shown by remember { mutableStateOf<ImageBitmap?>(null) }
    LaunchedEffect(atMs) { frameAt(atMs)?.let { shown = it } }
    val frame = shown ?: return
    val ratio = frame.width.toFloat() / frame.height
    val size = if (ratio >= 1f) {
        DpSize(SEEK_FRAME_EDGE, SEEK_FRAME_EDGE / ratio)
    } else {
        DpSize(SEEK_FRAME_EDGE * ratio, SEEK_FRAME_EDGE)
    }
    Image(
        frame,
        contentDescription = null,
        contentScale = ContentScale.Crop,
        modifier = Modifier
            .aboveThumb(fraction)
            .size(size)
            .clip(MinShapes.seekFrame)
            .border(1.dp, ViewerPlayRim, MinShapes.seekFrame),
    )
}

/**
 * Places the frame centred over the thumb at [fraction] (the thumb's centre
 * runs from half a thumb to the bar's width less half a thumb), kept inside
 * the bar's width, a gap above it. It takes no room: the frame floats over
 * the video, and the panel does not grow while dragging.
 */
private fun Modifier.aboveThumb(fraction: Float): Modifier = layout { measurable, constraints ->
    val frame = measurable.measure(constraints.copy(minWidth = 0, minHeight = 0))
    val bar = constraints.maxWidth
    val half = SEEK_THUMB.roundToPx() / 2
    val centre = half + (fraction.coerceIn(0f, 1f) * (bar - 2 * half)).roundToInt()
    val x = (centre - frame.width / 2).coerceIn(0, maxOf(0, bar - frame.width))
    val y = -(frame.height + MinSpacing.s8.roundToPx())
    layout(0, 0) { frame.place(x, y) }
}

/** How often the position under the slider moves. */
private const val PROGRESS_TICK_MS = 250L

/** The seek bar's thumb; [Modifier.aboveThumb] centres the frame on it. */
private val SEEK_THUMB = 14.dp

/** The longer side of the frame over the seek bar. */
private val SEEK_FRAME_EDGE = 96.dp

/** The board's chrome over a blank frame: no player runs in a preview. */
@MinPreviews
@Composable
private fun VideoPlayerChromePreview() {
    MinPreviewSurface {
        Box(Modifier.size(360.dp, 720.dp).background(ViewerGround)) {
            ViewerTopBar(
                MediaOrigin("Alexandra", timeMs = System.currentTimeMillis(), caption = ""),
                stringResource(R.string.video_close),
                onClose = {},
                modifier = Modifier.align(Alignment.TopCenter),
            ) {
                ViewerIconButton(MinIcons.PictureInPicture, stringResource(R.string.video_picture_in_picture)) {}
                ViewerIconButton(MinIcons.Share, stringResource(R.string.file_share)) {}
                ViewerIconButton(MinIcons.Download, stringResource(R.string.file_save)) {}
            }
            BigPlayButton(onClick = {}, enabled = true, modifier = Modifier.align(Alignment.Center))
            VideoControls(
                showPlay = true,
                playEnabled = true,
                onPlayPause = {},
                positionMs = 41_000,
                durationMs = 135_000,
                sizeText = "18.6 MB",
                onSeek = {},
                speed = 1.25f,
                onSpeed = {},
                onTouched = {},
                modifier = Modifier.align(Alignment.BottomCenter),
                speedsOpen = true,
            )
        }
    }
}

/** TASK-663: the frame over the bar while the thumb is dragged; a flat frame stands in for the video. */
@MinPreviews
@Composable
private fun VideoSeekFramePreview() {
    val ink = ViewerInk2
    val frame = remember {
        ImageBitmap(160, 90).also { Canvas(it).drawRect(Rect(0f, 0f, 160f, 90f), Paint().apply { color = ink }) }
    }
    MinPreviewSurface {
        Box(Modifier.size(360.dp, 360.dp).background(ViewerGround)) {
            VideoControls(
                showPlay = false,
                playEnabled = true,
                onPlayPause = {},
                positionMs = 41_000,
                durationMs = 135_000,
                sizeText = "18.6 MB",
                onSeek = {},
                speed = 1f,
                onSpeed = {},
                onTouched = {},
                modifier = Modifier.align(Alignment.BottomCenter),
                frameAt = { frame },
                draggedAt = 0.3f,
            )
        }
    }
}
