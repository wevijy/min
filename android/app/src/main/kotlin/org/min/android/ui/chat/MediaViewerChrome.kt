// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import org.min.android.R
import org.min.android.media.MediaOrigin
import org.min.android.media.MediaViewer
import org.min.android.media.ViewerImage
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.dateAndTime
import org.min.android.ui.components.rememberClockFormat
import org.min.android.ui.components.sameDay
import org.min.android.ui.theme.ViewerInk
import org.min.android.ui.theme.ViewerInk2
import org.min.android.ui.theme.ViewerScrim
import java.util.Date

/**
 * TASK-415: the open picture and the open video of [viewer], over the
 * chat. A video Media3 cannot play is closed and handed to another app.
 * TASK-445: the picture is shared and saved by [onSharePicture] and
 * [onSavePicture], the file's own ways out. TASK-729: a picture file also
 * opens in another app, as its file tile did ([FileRefActions.open]).
 * TASK-664: while the activity is in the picture-in-picture window the
 * player dialog steps aside; the root shows the video ([PictureInPictureVideo]).
 */
@Composable
internal fun MediaViewerHost(
    viewer: MediaViewer,
    files: FileRefActions,
    onSharePicture: (ViewerImage) -> Unit,
    onSavePicture: (ViewerImage) -> Unit,
) {
    val image by viewer.image.collectAsState()
    val video by viewer.video.collectAsState()
    val videoSpeed by viewer.videoSpeed.collectAsState()
    val pip = LocalVideoPictureInPicture.current
    image?.let { open ->
        ImageViewerDialog(
            open,
            onClose = viewer::closeImage,
            onShare = { onSharePicture(open) },
            onSave = { onSavePicture(open) },
            onOpenOutside = open.fileIdHex?.let { id -> { files.open(id) } },
        )
    }
    video?.takeUnless { pip?.inWindow == true }?.let { open ->
        val id = open.video.fileIdHex
        VideoPlayerDialog(
            open = open,
            onClose = viewer::closeVideo,
            onUnplayable = {
                viewer.closeVideo()
                files.open(id)
            },
            onShare = { files.share(id) },
            onSave = { files.save(id) },
            speed = videoSpeed,
            onSpeed = viewer::setVideoSpeed,
            // Not while the app lock is on: the window would hold the session open.
            onPictureInPicture = pip?.takeIf { it.offered }?.let { it::enter },
            onVideoFrame = pip?.let { it::frameBounds },
        )
    }
}

/**
 * TASK-415, decision of 2026-10-21: the viewer shows the picture or
 * the video under hidden system bars, as other players do; a swipe from an
 * edge brings them back over it for a moment. The bars belong to the
 * dialog's own window (the activity's controller does not reach it), and
 * they come back as the window closes.
 */
@Composable
internal fun ImmersiveSystemBars() {
    val view = LocalView.current
    DisposableEffect(view) {
        val window = (view.parent as? DialogWindowProvider)?.window
        val controller = window?.let { WindowCompat.getInsetsController(it, view) }
        controller?.systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        controller?.hide(WindowInsetsCompat.Type.systemBars())
        onDispose { controller?.show(WindowInsetsCompat.Type.systemBars()) }
    }
}

/**
 * The viewer's window is edge to edge (`decorFitsSystemWindows = false`), so
 * it owns its insets — MainActivity's root does not reach a dialog
 * (`ImeInsetOwnerTest`). A panel pads its [sides] by these to keep clear of
 * a display cutout, while its scrim still reaches the edge.
 */
@Composable
internal fun viewerInsets(sides: WindowInsetsSides): WindowInsets = WindowInsets.safeDrawing.only(sides)

/** The top panel of both boards: close, the sender and the time, then [actions]. */
@Composable
internal fun ViewerTopBar(
    origin: MediaOrigin,
    closeLabel: String,
    onClose: () -> Unit,
    modifier: Modifier = Modifier,
    actions: @Composable RowScope.() -> Unit = {},
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s4),
        modifier = modifier
            .fillMaxWidth()
            .background(ViewerScrim)
            .windowInsetsPadding(viewerInsets(WindowInsetsSides.Top + WindowInsetsSides.Horizontal))
            .heightIn(min = 56.dp)
            .padding(horizontal = MinSpacing.s4),
    ) {
        ViewerIconButton(MinIcons.X, closeLabel, onClose)
        Column(modifier = Modifier.weight(1f)) {
            Text(
                origin.sender,
                color = ViewerInk,
                style = MaterialTheme.typography.titleMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            // TASK-830: a profile photo has no time of its own.
            if (origin.timeMs != MediaOrigin.NO_TIME) {
                Text(
                    rememberViewerStamp(origin.timeMs),
                    color = ViewerInk2,
                    style = MaterialTheme.typography.labelMedium,
                    maxLines = 1,
                )
            }
        }
        actions()
    }
}

@Composable
internal fun ViewerIconButton(icon: ImageVector, label: String, onClick: () -> Unit) {
    IconButton(onClick = onClick) {
        Icon(icon, label, tint = ViewerInk, modifier = Modifier.size(22.dp))
    }
}

/** "Today, 14:01", else the date and the time. */
@Composable
private fun rememberViewerStamp(ms: Long): String {
    val ctx = LocalContext.current
    val clock = rememberClockFormat()
    val clockText = remember(ms, clock) { clock.format(Date(ms)) }
    val todayStamp = stringResource(R.string.viewer_stamp, stringResource(R.string.chat_date_today), clockText)
    return remember(ms, todayStamp) {
        val now = System.currentTimeMillis()
        if (sameDay(ms, now)) todayStamp else dateAndTime(ctx, ms, now)
    }
}
