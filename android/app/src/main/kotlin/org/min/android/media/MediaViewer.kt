// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.graphics.drawable.AnimatedImageDrawable
import androidx.media3.common.Player
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** Who sent a picture or a video, when, and its caption: the viewer's panels. */
data class MediaOrigin(val sender: String, val timeMs: Long, val caption: String) {
    companion object {
        /** TASK-830: a picture with no time of its own (a profile photo); the panel prints none. */
        const val NO_TIME = Long.MIN_VALUE
    }
}

/** A decoded picture the viewer shows; [erase] zeroes its pixels in place. */
interface ViewerPicture {
    /** The size the header named, before any sampling: what the panel prints. */
    val sourceWidth: Int
    val sourceHeight: Int
    fun erase()
}

/**
 * The real picture. Mutable on purpose: [erase] overwrites the pixels, so a
 * reference still held by a paused composition or a display list shows
 * nothing once the viewer is purged — `recycle()` would crash that draw.
 */
class BitmapPicture(
    val bitmap: Bitmap,
    override val sourceWidth: Int,
    override val sourceHeight: Int,
) : ViewerPicture {
    override fun erase() {
        if (bitmap.isMutable) bitmap.eraseColor(0)
    }
}

/**
 * TASK-671: an animated GIF or WebP, played full screen. Its frames live in
 * the decoder, out of reach; [erase] stops it and makes every later draw
 * transparent, so a held reference shows nothing once the viewer is purged.
 */
class AnimatedPicture(
    val drawable: AnimatedImageDrawable,
    override val sourceWidth: Int,
    override val sourceHeight: Int,
) : ViewerPicture {
    override fun erase() {
        drawable.stop()
        drawable.alpha = 0
    }
}

/**
 * The open image: [picture] is `null` while decoding and when [failed].
 * [bytes] are the bubble's own, held while open for "Share" and "Save"
 * (TASK-445). [fileIdHex] names the file a picture file came from
 * (TASK-729: "Open in another app"); `null` for an inline picture.
 */
class ViewerImage(
    val origin: MediaOrigin,
    val bytes: ByteArray,
    val picture: ViewerPicture?,
    val failed: Boolean,
    val fileIdHex: String? = null,
) {
    val byteSize: Int get() = bytes.size
}

/** The video's player as the viewer drives it; the real one is [ExoVideoHandle]. */
interface VideoHandle {
    /** What the screen draws and its controls drive; `null` only in tests. */
    val player: Player?
    fun pause()
    fun release()
    fun positionMs(): Long

    /** `<= 0` while unknown. */
    fun durationMs(): Long

    /** Play at [speed]; the pitch stays. */
    fun setSpeed(speed: Float)

    /** TASK-663: frames for the seek bar, released with the player; `null` in tests. */
    val seekFrames: SeekFrames? get() = null
}

/** TASK-662: where a video starts and how fast it plays. */
data class VideoStart(val positionMs: Long = 0, val speed: Float = PlaybackSpeeds.NORMAL)

class OpenVideo(val video: PlayableVideo, val origin: MediaOrigin, val handle: VideoHandle)

/**
 * TASK-415: the open full-screen image and the open video, one each per
 * process (`MinApp.mediaViewer`), like the voice player. Living outside the
 * composition, they survive rotation; and the app can reach them when the
 * composition cannot — a backgrounded Activity does not recompose, so a
 * purge done through UI state would wait for the user to come back.
 *
 * - Opening a video pauses the voice ([pauseVoice]); the video's player also
 *   takes audio focus ([ExoVideoHandle]).
 * - [purge] (app lock in the background, `resetNode`) erases the picture's
 *   pixels and releases the video's player with its buffers. A decode that
 *   ends after a close or a purge erases what it made instead of showing it.
 * - TASK-662: a closed video leaves its position in [positions] (memory only,
 *   forgotten by [purge]) and opens there again; [videoSpeed] is the speed of
 *   this run of the app, for the open video and the next ones.
 *
 * Main thread only.
 */
class MediaViewer(
    private val scope: CoroutineScope,
    private val decode: suspend (ByteArray) -> ViewerPicture?,
    private val pauseVoice: () -> Unit,
    private val videoFactory: (PlayableVideo, VideoStart) -> VideoHandle,
) {
    private val _image = MutableStateFlow<ViewerImage?>(null)
    val image: StateFlow<ViewerImage?> = _image.asStateFlow()

    private val _video = MutableStateFlow<OpenVideo?>(null)
    val video: StateFlow<OpenVideo?> = _video.asStateFlow()

    private val _videoSpeed = MutableStateFlow(PlaybackSpeeds.NORMAL)
    val videoSpeed: StateFlow<Float> = _videoSpeed.asStateFlow()

    /** Keyed by the file id, which never leaves the process from here. */
    private val positions = ResumePositions()

    /** Bumped by every open and close: a decode of an older one is stale. */
    private var imageGeneration = 0

    fun openImage(bytes: ByteArray, origin: MediaOrigin, fileIdHex: String? = null) {
        closeImage()
        val generation = imageGeneration
        _image.value = ViewerImage(origin, bytes, picture = null, failed = false, fileIdHex = fileIdHex)
        scope.launch {
            val picture = decode(bytes)
            if (generation != imageGeneration) {
                picture?.erase()
                return@launch
            }
            _image.value = ViewerImage(origin, bytes, picture, failed = picture == null, fileIdHex = fileIdHex)
        }
    }

    fun closeImage() {
        imageGeneration++
        val open = _image.value ?: return
        _image.value = null
        open.picture?.erase()
    }

    fun openVideo(video: PlayableVideo, origin: MediaOrigin) {
        closeVideo()
        pauseVoice()
        val start = VideoStart(positions.startOf(video.fileIdHex), _videoSpeed.value)
        _video.value = OpenVideo(video, origin, videoFactory(video, start))
    }

    fun closeVideo() {
        val open = _video.value ?: return
        _video.value = null
        positions.record(open.video.fileIdHex, open.handle.positionMs(), open.handle.durationMs())
        open.handle.release()
    }

    /** The speed of the open video and of the next ones. */
    fun setVideoSpeed(speed: Float) {
        _videoSpeed.value = speed
        _video.value?.handle?.setSpeed(speed)
    }

    /**
     * The process went to the background. Behind the app lock nothing
     * decrypted stays; without it the image stays open and the video pauses.
     */
    fun background(locked: Boolean) {
        if (locked) purge() else _video.value?.handle?.pause()
    }

    fun purge() {
        closeImage()
        closeVideo()
        positions.clear()
    }
}
