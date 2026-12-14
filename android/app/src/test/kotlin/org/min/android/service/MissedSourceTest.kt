// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.min_ffi.NodeEvent

/**
 * TASK-182 item 13: which inbound event raises a missed notification, under
 * which key, and which mute silences it.
 */
class MissedSourceTest {

    private val none: (String) -> Boolean = { false }

    @Test
    fun direct_message_keys_by_sender_hash() {
        val ev = direct()
        assertEquals(SRC, MissedSource.keyFor(ev, none, none, none))
    }

    @Test
    fun spooled_message_keys_by_sender_hash() {
        val ev = NodeEvent.BackgroundMessageSpooled(SRC)
        assertEquals(SRC, MissedSource.keyFor(ev, none, none, none))
    }

    @Test
    fun group_message_keys_by_group() {
        val ev = NodeEvent.GroupMessageReceived(GID, SRC, SRC, "hi".toByteArray(), 0L)
        assertEquals("g:$GID", MissedSource.keyFor(ev, none, none, none))
    }

    @Test
    fun channel_post_keys_by_channel() {
        val ev = NodeEvent.ChannelPostReceived(RID, SRC, 1.0, "hi", null, 0L)
        assertEquals("c:$RID", MissedSource.keyFor(ev, none, none, none))
    }

    @Test
    fun muted_contact_silences_direct_only() {
        val mutedSrc: (String) -> Boolean = { it == SRC }
        assertNull(MissedSource.keyFor(direct(), mutedSrc, none, none))
        // Muting a person does not mute the group they write in.
        assertEquals(
            "g:$GID",
            MissedSource.keyFor(NodeEvent.GroupMessageReceived(GID, SRC, SRC, byteArrayOf(), 0L), mutedSrc, none, none),
        )
    }

    /** TASK-428: the block lives only in Android, so the shade must not show a blocked sender. */
    @Test
    fun blocked_contact_raises_nothing_for_a_direct_message() {
        val blocked: (String) -> Boolean = { it == SRC }
        assertNull(MissedSource.keyFor(direct(), none, blocked, none))
        assertNull(MissedSource.keyFor(NodeEvent.BackgroundMessageSpooled(SRC), none, blocked, none))
    }

    /** Control: the same events from a contact neither blocked nor muted raise their key. */
    @Test
    fun control_unblocked_unmuted_contact_raises_its_key() {
        val blockedOther: (String) -> Boolean = { it == "ff" + SRC.drop(2) }
        assertEquals(SRC, MissedSource.keyFor(direct(), none, blockedOther, none))
        assertEquals(SRC, MissedSource.keyFor(NodeEvent.BackgroundMessageSpooled(SRC), none, blockedOther, none))
    }

    @Test
    fun muted_group_and_channel_are_silenced() {
        val mutedChats: (String) -> Boolean = { it == "g:$GID" || it == "c:$RID" }
        assertNull(MissedSource.keyFor(NodeEvent.GroupMessageReceived(GID, SRC, SRC, byteArrayOf(), 0L), none, none, mutedChats))
        assertNull(MissedSource.keyFor(NodeEvent.ChannelPostReceived(RID, SRC, 1.0, "hi", null, 0L), none, none, mutedChats))
        // A direct chat is not silenced by a chat-mute of some group.
        assertEquals(SRC, MissedSource.keyFor(NodeEvent.BackgroundMessageSpooled(SRC), none, none, mutedChats))
    }

    @Test
    fun ids_are_lowercased_like_ui_keys() {
        val ev = NodeEvent.GroupMessageReceived(GID.uppercase(), SRC, SRC, byteArrayOf(), 0L)
        assertEquals("g:$GID", MissedSource.keyFor(ev, none, none, none))
    }

    @Test
    fun other_events_raise_nothing() {
        assertNull(MissedSource.keyFor(NodeEvent.PeerConnected("x"), none, none, none))
    }

    @Test
    fun only_direct_keys_deep_link_to_a_chat() {
        assertTrue(MissedSource.isDirect(SRC))
        assertFalse(MissedSource.isDirect("g:$GID"))
        assertFalse(MissedSource.isDirect("c:$RID"))
    }

    private fun direct() = NodeEvent.LxmfReceived(
        sourceHashHex = SRC,
        timestampUnix = 1.0,
        title = "",
        content = "hi",
        verified = true,
        replyQuote = null,
        replyTo = null,
        image = null,
        files = emptyList(),
        resourceRhashHex = null,
        viaRelay = false,
        fileIdHex = null,
        fileName = null,
        voice = false,
        receivedAtMs = 0L,
        attachmentsDropped = 0u,
    )

    private companion object {
        const val SRC = "00112233445566778899aabbccddeeff"
        const val GID = "a1b2c3d4"
        const val RID = "e5f60718"
    }
}
