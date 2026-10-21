// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest

/**
 * TASK-444: whether the video player's panels are shown. A tap on the
 * video shows or hides them, as in other players; while the video plays
 * they go by themselves [AUTO_HIDE_MS] after they were shown or last
 * touched; a pause brings them back and they stay.
 */
@Stable
internal class PlayerPanels {
    var shown by mutableStateOf(true)
        private set

    /** Bumped by every touch: the auto-hide counts from the last one. */
    private var touches by mutableIntStateOf(0)

    /** A tap on the video. */
    fun tap() {
        shown = !shown
        touches++
    }

    /** A control was used (the seek bar): the panels stay a while longer. */
    fun touched() {
        touches++
    }

    /** Runs as long as the player is on screen; [playing] is read as state. */
    suspend fun follow(playing: () -> Boolean) {
        var wasPlaying: Boolean? = null
        snapshotFlow { Triple(playing(), shown, touches) }.collectLatest { (now, visible, _) ->
            val paused = !now && wasPlaying == true
            wasPlaying = now
            if (paused) shown = true
            if (now && visible) {
                delay(AUTO_HIDE_MS)
                shown = false
            }
        }
    }

    companion object {
        /**
         * How long the panels stay over a playing video. Long enough to reach
         * a control after a tap shows them (a tap is well under a second, and
         * any use of the seek bar or play/pause starts the count again); short
         * enough that the picture is soon clear. A choice, not a measurement.
         */
        const val AUTO_HIDE_MS = 3_000L
    }
}
