// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import java.io.IOException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-398: the reader side of the exchange in one tap, run against the
 * real card side ([MinCardSession]) over an in-memory link. The reader
 * reads the peer's card, then writes its own back in the same session; a
 * peer on the old one-way protocol answers the write with "unknown
 * command" and the exchange ends one way, not with an error.
 */
class MinCardExchangeTest {

    private fun payload(size: Int, seed: Int): ByteArray =
        ByteArray(size) { ((it * 31 + seed) and 0xFF).toByte() }

    private val mine = payload(7058 + 20, seed = 3)
    private val theirs = payload(7058 + 64, seed = 9)

    private class Peer(card: ByteArray?) {
        val received = mutableListOf<ByteArray>()
        val session = MinCardSession(card = { card }, onStep = {}, onReceived = { received += it })
        val commands = mutableListOf<ByteArray>()
    }

    /** A link to [peer] that drops the field after [dropAfter] commands. */
    private fun link(peer: Peer, dropAfter: Int = Int.MAX_VALUE) = ApduLink { cmd ->
        if (peer.commands.size >= dropAfter) throw IOException("Tag was lost")
        peer.commands += cmd
        peer.session.process(cmd)
    }

    /** The card side of builds before TASK-398: SELECT and READ, anything else "unknown INS". */
    private fun oldPeer(card: ByteArray) = ApduLink { cmd ->
        when {
            MinCardApdu.isSelectOurAid(cmd) -> MinCardApdu.ok(MinCardApdu.header(card.size))
            MinCardApdu.readIndex(cmd) != null ->
                MinCardApdu.chunkOf(card, MinCardApdu.readIndex(cmd)!!)?.let { MinCardApdu.ok(it) }
                    ?: MinCardApdu.statusOnly(MinCardApdu.SW_BAD_INDEX)
            else -> MinCardApdu.statusOnly(MinCardApdu.SW_INS_NOT_SUPPORTED)
        }
    }

    @Test
    fun one_session_moves_both_cards() {
        val peer = Peer(theirs)
        val steps = mutableListOf<NfcStep>()

        val outcome = MinCardExchange.run(link(peer), ownCard = mine, onStep = { steps += it })

        assertTrue("got $outcome", outcome is NfcReadOutcome.Success)
        outcome as NfcReadOutcome.Success
        assertArrayEquals(theirs, outcome.card)
        assertEquals(WriteBack.SENT, outcome.writeBack)
        assertArrayEquals("the peer has our card", mine, peer.received.single())

        val readTotal = MinCardApdu.chunkCount(theirs.size)
        val writeTotal = MinCardApdu.chunkCount(mine.size)
        assertEquals(NfcStep.Found, steps.first())
        assertEquals(NfcStep.Receiving(readTotal, readTotal), steps.last { it is NfcStep.Receiving })
        assertEquals(NfcStep.Sending(writeTotal, writeTotal), steps.last())
        assertTrue("reads come before writes", steps.indexOfFirst { it is NfcStep.Sending } > steps.indexOfLast { it is NfcStep.Receiving })
    }

    @Test
    fun a_peer_on_the_old_protocol_gives_its_card_and_the_exchange_ends_one_way() {
        val outcome = MinCardExchange.run(oldPeer(theirs), ownCard = mine, onStep = {})

        assertTrue("got $outcome", outcome is NfcReadOutcome.Success)
        outcome as NfcReadOutcome.Success
        assertArrayEquals(theirs, outcome.card)
        assertEquals(WriteBack.PEER_ONE_WAY, outcome.writeBack)
    }

    @Test
    fun a_field_drop_during_the_write_back_keeps_the_card_we_read() {
        val peer = Peer(theirs)
        val readCommands = 1 + MinCardApdu.chunkCount(theirs.size)
        // SELECT, every READ, BEGIN and five UPDATEs, then the phones drift apart.
        val outcome = MinCardExchange.run(link(peer, dropAfter = readCommands + 1 + 5), ownCard = mine, onStep = {})

        assertTrue("got $outcome", outcome is NfcReadOutcome.Success)
        outcome as NfcReadOutcome.Success
        assertArrayEquals(theirs, outcome.card)
        assertEquals(WriteBack.INTERRUPTED, outcome.writeBack)
        assertTrue("the peer got nothing", peer.received.isEmpty())
        assertEquals(SessionEnd(sentAll = true, writeStarted = true, received = false), peer.session.deactivated())
    }

    @Test
    fun a_field_drop_during_the_read_is_an_interruption() {
        val outcome = MinCardExchange.run(link(Peer(theirs), dropAfter = 4), ownCard = mine, onStep = {})
        assertTrue("got $outcome", outcome is NfcReadOutcome.Interrupted)
    }

    @Test
    fun without_a_card_of_our_own_nothing_is_written() {
        val peer = Peer(theirs)
        val outcome = MinCardExchange.run(link(peer), ownCard = null, onStep = {})

        assertEquals(WriteBack.NOT_OFFERED, (outcome as NfcReadOutcome.Success).writeBack)
        assertEquals("SELECT and the READs only", 1 + MinCardApdu.chunkCount(theirs.size), peer.commands.size)
    }

    @Test
    fun a_peer_not_on_the_exchange_screen_is_not_armed() {
        val outcome = MinCardExchange.run(link(Peer(null)), ownCard = mine, onStep = {})
        assertEquals(NfcReadOutcome.NotArmed, outcome)
    }
}
