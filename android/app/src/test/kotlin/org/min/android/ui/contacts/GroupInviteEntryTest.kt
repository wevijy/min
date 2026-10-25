// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.identity.ContactHash
import org.min.android.qr.IntroQrAssembler
import org.min.android.ui.chats.ScannedCode
import org.min.android.ui.chats.classifyScanned
import org.min.android.uri.InviteUri

/**
 * TASK-455: with "+" no longer opening `NewChatDialog`, a group-invite link
 * (`min://invite`) has no way in: the card sheet that "+" and Nearby open
 * takes it neither pasted nor scanned. The decision 2026-10-25: it
 * returns together with groups. The control shows the link is a valid invite
 * that the paused scanner still recognises.
 */
class GroupInviteEntryTest {

    private val invite = InviteUri.build(
        groupIdHex = "11".repeat(16),
        inviterHashHex = "2".repeat(ContactHash.HEX_LEN),
        inviterKeyHex = "33".repeat(32),
        tokenHex = "44".repeat(32),
    )

    @Test
    fun control_the_link_is_a_valid_group_invite() {
        assertTrue(classifyScanned(invite) is ScannedCode.Invite)
    }

    @Test
    fun the_card_sheet_refuses_a_pasted_group_invite() {
        val step = reduce(CardSheetState(CardSheetMode.SCAN), CardSheetEvent.Paste(invite))
        assertEquals(CardLink.Bad(invite), step.state.link)
        assertEquals(null, step.effect)
    }

    @Test
    fun the_card_camera_ignores_a_group_invite_qr() {
        assertEquals(IntroQrAssembler.Offer.Ignored, IntroQrAssembler().offer(invite))
    }
}
