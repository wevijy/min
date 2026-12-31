// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-855: a picture or voice note inside a message, deleted from "Data and
 * storage", leaves the message with its picture type or file name and no
 * bytes; the history then gives no size. The bubble says what was there
 * instead of an empty place or a player that cannot play. Controls: the
 * same message as the history gives it with its bytes still here.
 */
@RunWith(RobolectricTestRunner::class)
class AttachmentFreedBubbleTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private val empty = ChatMsg("1", mine = false, text = "", timeMs = 0L)

    private fun shown(msg: ChatMsg, line: String): Int {
        compose.setContent { MinTheme { Bubble(msg) } }
        return compose.onAllNodesWithText(line, useUnmergedTree = true).fetchSemanticsNodes().size
    }

    @Test
    fun a_freed_picture_says_so() {
        val line = app.getString(R.string.chat_photo_freed)
        assertEquals(1, shown(empty.copy(imageType = "webp"), line))
    }

    @Test
    fun control_a_picture_still_here_does_not() {
        val line = app.getString(R.string.chat_photo_freed)
        assertEquals(0, shown(empty.copy(imageType = "webp", imageSize = 1_146), line))
    }

    @Test
    fun a_freed_voice_note_says_so() {
        val line = app.getString(R.string.chat_voice_freed)
        assertEquals(1, shown(empty.copy(fileName = "voice_1.ogg", voice = true), line))
    }

    @Test
    fun control_a_voice_note_still_here_does_not() {
        val line = app.getString(R.string.chat_voice_freed)
        assertEquals(0, shown(empty.copy(fileName = "voice_1.ogg", voice = true, fileSize = 376), line))
    }

    @Test
    fun a_freed_file_keeps_its_name() {
        compose.setContent { MinTheme { Bubble(empty.copy(fileName = "a.pdf")) } }
        compose.onAllNodesWithText("a.pdf  ·  ${app.getString(R.string.file_gone)}", useUnmergedTree = true)
            .assertCountEquals(1)
    }

    @Test
    fun only_a_history_row_without_its_bytes_is_freed() {
        val picture = empty.copy(imageType = "webp")
        val file = empty.copy(fileName = "a.bin")
        val cases = listOf(
            "picture, no size" to (picture.pictureFreed() to true),
            "picture with its size" to (picture.copy(imageSize = 1).pictureFreed() to false),
            "picture live, with bytes" to (picture.copy(imageBytes = byteArrayOf(1)).pictureFreed() to false),
            "no picture" to (empty.pictureFreed() to false),
            "file, no size" to (file.fileFreed() to true),
            "file with its size" to (file.copy(fileSize = 1).fileFreed() to false),
            "file live, with bytes" to (file.copy(fileBytes = byteArrayOf(1)).fileFreed() to false),
            "file by reference" to (file.copy(fileIdHex = "00").fileFreed() to false),
            "file being prepared" to (file.copy(preparing = true).fileFreed() to false),
            "no file" to (empty.fileFreed() to false),
        )
        val wrong = cases.filter { (_, c) -> c.first != c.second }.map { it.first }
        assertEquals("cases ${cases.size}", emptyList<String>(), wrong)
    }
}
