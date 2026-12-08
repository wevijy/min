// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

/**
 * TASK-664: when the open video goes to the picture-in-picture window, and
 * what the window shows. The Android side is `VideoPictureInPicture`.
 */
object PictureInPicturePolicy {

    /**
     * Leaving Min (home, recents) sends the video to the window only while
     * it plays, and never from behind the app lock: a locked Min shows
     * nothing of itself, in a window or out of it.
     */
    fun entersOnLeave(videoOpen: Boolean, playing: Boolean, locked: Boolean): Boolean =
        videoOpen && playing && !locked

    /**
     * The window shows the picture only while a video is open and Min is not
     * locked. Locked — the screen went off with the window up, so the
     * session locked — the window is blank: the player is gone
     * ([MediaViewer.purge]) and no surface is left to hold its last frame.
     */
    fun showsPicture(videoOpen: Boolean, locked: Boolean): Boolean = videoOpen && !locked

    /**
     * The window's shape as width to height: the video's own, inside the
     * range Android accepts (it throws outside); `null` while the size is unknown.
     */
    fun aspect(width: Int, height: Int): Pair<Int, Int>? {
        if (width <= 0 || height <= 0) return null
        val ratio = width.toDouble() / height
        return when {
            ratio > MAX_RATIO -> RATIO_LONG to RATIO_SHORT
            ratio < 1 / MAX_RATIO -> RATIO_SHORT to RATIO_LONG
            else -> width to height
        }
    }

    /**
     * Android's limit is 2.39:1 either way (`config_pictureInPictureMaxAspectRatio`);
     * the clamp stays a hair inside it, so a float rounding at the edge is not a throw.
     */
    const val MAX_RATIO = 2.38
    private const val RATIO_LONG = 238
    private const val RATIO_SHORT = 100
}
