// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-429: the gate on the action itself. A stale menu, or a player opened
 * before the peer's `min:nofwd` arrived, still calls share and save; the
 * actions refuse a file that must stay in the chat.
 */
class FileRefActionsTest {

    private val shared = mutableListOf<String>()
    private val saved = mutableListOf<String>()

    private fun actions(leaves: (String) -> Boolean) = fileRefActions(
        shareFile = { shared += it },
        saveFile = { saved += it },
        mayLeaveChat = leaves,
    )

    @Test
    fun share_and_save_refuse_a_file_that_stays() {
        val actions = actions { false }
        actions.share(FILE)
        actions.save(FILE)
        assertEquals(emptyList<String>(), shared)
        assertEquals(emptyList<String>(), saved)
    }

    /** CONTROL: a file that may leave is shared and saved. */
    @Test
    fun control_share_and_save_go_through_for_a_file_that_leaves() {
        val actions = actions { true }
        actions.share(FILE)
        actions.save(FILE)
        assertEquals(listOf(FILE), shared)
        assertEquals(listOf(FILE), saved)
    }

    /** The answer is asked at the tap, not when the actions were built. */
    @Test
    fun the_gate_is_asked_at_the_tap() {
        var asked = false
        val actions = actions { true.also { asked = true } }
        assertFalse(asked)
        actions.share(FILE)
        assertTrue(asked)
    }

    private companion object {
        const val FILE = "ab"
    }
}

/** [FileRefActions] with everything but sharing, saving, the gate and [info] inert. */
internal fun fileRefActions(
    shareFile: (String) -> Unit = {},
    saveFile: (String) -> Unit = {},
    mayLeaveChat: (String) -> Boolean,
    info: suspend (String) -> uniffi.min_ffi.FileMeta? = { null },
) = FileRefActions(
    info = info,
    download = { _, _ -> },
    pause = {},
    open = {},
    play = {},
    shareFile = shareFile,
    saveFile = saveFile,
    mayLeaveChat = mayLeaveChat,
    upload = {},
    cancelUpload = {},
    uploadByHand = { false },
)
