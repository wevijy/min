// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.addrHex
import org.min.android.qr.IntroQr

/**
 * TASK-396 AC#4: the new-chat scanner reads what the camera sees and decides
 * what it is. A frame of a contact card used to fall through to "raw text in
 * the address field" (and read as an invalid address); it now goes to the
 * card scanner, which collects the rest of the frames.
 */
class ScannedCodeTest {

    private val hash = addrHex("cd20711c21e5be5fd6535779f1c3664a")

    @Test
    fun a_card_frame_goes_to_the_card_scanner() {
        val frame = IntroQr.frames(ByteArray(2000) { it.toByte() }).first()
        assertEquals(ScannedCode.CardFrame, classifyScanned(frame))
    }

    @Test
    fun an_old_contact_qr_still_fills_the_address() {
        val code = classifyScanned("min://contact?hash=$hash&name=Ann")
        assertTrue("got $code", code is ScannedCode.Contact)
        assertEquals(hash, (code as ScannedCode.Contact).uri.hash)
        assertEquals("Ann", code.uri.name)
    }

    @Test
    fun an_invite_without_its_key_is_stale() {
        assertEquals(ScannedCode.StaleInvite, classifyScanned("min://invite?gid=ab&inviter=$hash"))
    }

    @Test
    fun anything_else_is_raw_text() {
        assertEquals(ScannedCode.Raw("hello"), classifyScanned("hello"))
    }
}
