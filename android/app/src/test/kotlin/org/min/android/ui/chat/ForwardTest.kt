// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.min_ffi.FilePullState

/**
 * TASK-457: when the sheet offers "Forward", and what a forward may take.
 * The nofwd arms hold the message fixed and change only the peer's
 * request, so the item's absence is the policy's doing.
 */
class ForwardTest {

    private val theirs = ChatMsg(id = "1", mine = false, text = "привет", timeMs = 1)
    private val ours = theirs.copy(id = "2", mine = true)

    /** ARM: a peer who never asked — their message goes out. */
    @Test
    fun a_peers_message_is_forwardable_without_nofwd() {
        assertTrue(forwardOffered(theirs, peerAskedNoForward = false))
    }

    /** COUNTERFACTUAL: the same message once the peer asked `min:nofwd` — hidden. */
    @Test
    fun the_peers_nofwd_hides_forward_on_their_message() {
        assertFalse(forwardOffered(theirs, peerAskedNoForward = true))
    }

    /** One's own message goes whatever the peer asked. */
    @Test
    fun ones_own_message_is_forwardable_under_nofwd() {
        assertTrue(forwardOffered(ours, peerAskedNoForward = true))
    }

    @Test
    fun a_file_or_a_picture_without_text_is_forwardable() {
        assertTrue(forwardOffered(ours.copy(text = "", fileIdHex = "ab"), false))
        assertTrue(forwardOffered(ours.copy(text = "", imageType = "webp", imageSize = 10), false))
        assertTrue(forwardOffered(ours.copy(text = "", fileName = "voice_1.ogg", voice = true), false))
    }

    @Test
    fun a_service_row_a_sealing_file_or_nothing_is_not() {
        assertFalse(forwardOffered(ours.copy(system = true), false))
        assertFalse(forwardOffered(ours.copy(text = "", fileName = "a.mp4", preparing = true), false))
        assertFalse(forwardOffered(ours.copy(text = "  "), false))
    }

    @Test
    fun the_forward_carries_the_edited_text() {
        assertEquals("новое", ours.copy(editContent = "новое").forwardText())
        assertEquals("привет", ours.forwardText())
    }

    @Test
    fun a_file_by_id_is_not_inline_a_picture_in_the_row_is() {
        assertFalse(ours.copy(fileIdHex = "ab", fileName = "a.mp4").carriesInline())
        assertTrue(ours.copy(imageType = "webp").carriesInline())
        assertFalse(ours.carriesInline())
    }

    @Test
    fun the_picker_lists_contacts_without_the_saved_chat() {
        val rows = listOf("aa", "me", "bb")
        assertEquals(listOf("aa", "bb"), forwardTargets("me", rows) { it })
        assertEquals(rows, forwardTargets(null, rows) { it })
    }

    /**
     * Only a file whole here is forwarded; a peer's file not downloaded, or
     * one freed, is not.
     */
    @Test
    fun only_a_file_held_here_is_forwarded() {
        assertTrue("own file, never pulled", heldHere(dropped = false, pull = null))
        assertTrue("pulled to the end", heldHere(false, FilePullState.DONE))
        assertFalse("offered, not downloaded", heldHere(false, FilePullState.OFFERED))
        assertFalse("downloading", heldHere(false, FilePullState.DOWNLOADING))
        assertFalse("asks to download", heldHere(false, FilePullState.ASK_TO_DOWNLOAD))
        assertFalse("freed", heldHere(dropped = true, pull = null))
        assertFalse("pulled, then freed", heldHere(true, FilePullState.DONE))
    }
}
