// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

/**
 * TASK-664: when the open video goes to the picture-in-picture window, and
 * what the window shows. The Android side is `VideoPictureInPicture`.
 */
object PictureInPicturePolicy {

    /**
     * Whether the window is offered at all — the button, the move on leaving.
     * Not while the app lock is on ([lockEnabled]: the setting, not the
     * session's state). The lock locks the session when the process goes to
     * the background, and an activity in the window is paused, not stopped:
     * with the PIN on, "home" during a video left Min in the window with its
     * session open, one tap from the whole app without the PIN (security
     * review of TASK-664, `PictureInPictureLockTest`).
     */
    fun offered(lockEnabled: Boolean): Boolean = !lockEnabled

    /**
     * Leaving Min (home, recents) sends the video to the window only while
     * it plays, never from behind the lock screen ([locked]), and never
     * while the app lock is on ([offered]).
     */
    fun entersOnLeave(videoOpen: Boolean, playing: Boolean, locked: Boolean, lockEnabled: Boolean): Boolean =
        offered(lockEnabled) && videoOpen && playing && !locked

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
