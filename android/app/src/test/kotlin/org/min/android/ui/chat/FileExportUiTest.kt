// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.media3.exoplayer.ExoPlayer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.media.MediaOrigin
import org.min.android.media.MediaViewer
import org.min.android.media.PlayableVideo
import org.min.android.media.VideoHandle
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.FileMeta

/**
 * TASK-429: "Share" and "Save to Downloads" are shown only for a file that
 * may leave the chat ([FileRefActions.mayLeaveChat]) — in the bubble's menu
 * and in the video player. The rule itself is measured in `ForwardPolicyTest`;
 * here the screens obey it, with the control arm where the file leaves.
 */
@RunWith(RobolectricTestRunner::class)
class FileExportUiTest {

    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private val ctx = RuntimeEnvironment.getApplication()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private fun str(id: Int) = ctx.getString(id)

    @After
    fun tearDown() {
        scope.cancel()
    }

    private val meta = FileMeta(
        name = "report.pdf",
        mime = "application/pdf",
        size = 1_000uL,
        pull = null,
        dropped = false,
        peerHasIt = false,
        preview = null,
        upload = null,
    )

    private fun openChipMenu(leaves: Boolean) {
        val actions = fileRefActions(mayLeaveChat = { leaves }, info = { meta })
        compose.setContent {
            MinTheme {
                FileRefChip(
                    fileIdHex = FILE,
                    fallbackName = null,
                    mine = false,
                    live = null,
                    peerReceived = null,
                    peerHasIt = false,
                    liveUpload = null,
                    epoch = 0,
                    actions = actions,
                )
            }
        }
        compose.waitForIdle()
        compose.onNodeWithText("report.pdf", substring = true).performClick()
        compose.waitForIdle()
    }

    @Test
    fun the_menu_of_a_file_that_stays_has_no_share_and_no_save() {
        openChipMenu(leaves = false)
        compose.onAllNodesWithText(str(R.string.file_open)).assertCountEquals(1)
        compose.onAllNodesWithText(str(R.string.file_share)).assertCountEquals(0)
        compose.onAllNodesWithText(str(R.string.file_save)).assertCountEquals(0)
    }

    /** CONTROL: the same menu for a file that leaves has both. */
    @Test
    fun control_the_menu_of_a_file_that_leaves_has_share_and_save() {
        openChipMenu(leaves = true)
        compose.onAllNodesWithText(str(R.string.file_open)).assertCountEquals(1)
        compose.onAllNodesWithText(str(R.string.file_share)).assertCountEquals(1)
        compose.onAllNodesWithText(str(R.string.file_save)).assertCountEquals(1)
    }

    /**
     * The player opened while the file could leave; the peer's request
     * arrives with the player open, and its share and save go away.
     */
    @Test
    fun the_player_drops_share_and_save_when_the_request_arrives() {
        var leaves by mutableStateOf(true)
        val viewer = MediaViewer(
            scope,
            decode = { null },
            pauseVoice = {},
            videoFactory = { IdlePlayerHandle(ExoPlayer.Builder(ctx).build()) },
        )
        val actions = fileRefActions(mayLeaveChat = { leaves })
        try {
            viewer.openVideo(
                PlayableVideo(FILE, "video/mp4", 4_096) { _, len -> ByteArray(len) },
                MediaOrigin("Alexandra", timeMs = 0L, caption = ""),
            )
            compose.setContent { MinTheme { MediaViewerHost(viewer, actions) } }
            compose.waitForIdle()
            compose.onAllNodesWithContentDescription(str(R.string.file_share)).assertCountEquals(1)
            compose.onAllNodesWithContentDescription(str(R.string.file_save)).assertCountEquals(1)

            leaves = false
            compose.waitForIdle()
            compose.onAllNodesWithContentDescription(str(R.string.file_share)).assertCountEquals(0)
            compose.onAllNodesWithContentDescription(str(R.string.file_save)).assertCountEquals(0)
            // The player itself stays: only the ways out are gone.
            compose.onAllNodesWithContentDescription(str(R.string.video_close)).assertCountEquals(1)
        } finally {
            viewer.purge()
        }
    }

    /**
     * A player with no media: it never fails, so the dialog stays open
     * (fake bytes would fail to parse and close it through `onUnplayable`).
     */
    private class IdlePlayerHandle(override val player: ExoPlayer) : VideoHandle {
        override fun pause() = player.pause()
        override fun release() = player.release()
    }

    private companion object {
        const val FILE = "ab"
    }
}
