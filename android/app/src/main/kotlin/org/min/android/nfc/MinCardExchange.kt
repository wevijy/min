// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

/** One command APDU out, its response back: ISO-DEP on a phone, a fake in a test. */
fun interface ApduLink {
    fun transceive(command: ByteArray): ByteArray
}

/** TASK-398: what became of our own card in a tap the reader started. */
enum class WriteBack {
    /** The peer took our card whole: both have each other now. */
    SENT,

    /** The peer runs an older build that only gives its card. */
    PEER_ONE_WAY,

    /** The field went before our card was through; the next tap repeats the exchange. */
    INTERRUPTED,

    /** We had no card to give (not armed). */
    NOT_OFFERED,
}

/**
 * ONBOARD-1-NFC + TASK-398: the reader side of one tap over any [ApduLink].
 * Read the peer's card by index (a pass that brings nothing new ends it),
 * then write ours back in the same session: BEGIN, UPDATE per chunk, END.
 * Plain Kotlin, so the sequence runs in a test against [MinCardSession].
 *
 * A field drop while reading is [NfcReadOutcome.Interrupted]; once the
 * peer's card is whole it is kept whatever happens to the write-back.
 */
object MinCardExchange {

    /** Passes over the missing chunks at most; a pass without progress ends sooner. */
    private const val MAX_PASSES = 8

    fun run(link: ApduLink, ownCard: ByteArray?, onStep: (NfcStep) -> Unit): NfcReadOutcome {
        val read = try {
            readPeer(link, onStep)
        } catch (e: Exception) {
            // The field vanished between transceives — the most ordinary outcome if the
            // phones drifted apart. Not an application error.
            return NfcReadOutcome.Interrupted(e.message ?: "NFC")
        }
        val card = when (read) {
            is ReadResult.Ended -> return read.outcome
            is ReadResult.Card -> read.bytes
        }
        val writeBack = if (ownCard == null) {
            WriteBack.NOT_OFFERED
        } else {
            try {
                writeOwn(link, ownCard, onStep)
            } catch (_: Exception) {
                WriteBack.INTERRUPTED
            }
        }
        return NfcReadOutcome.Success(card, writeBack)
    }

    private sealed interface ReadResult {
        class Card(val bytes: ByteArray) : ReadResult
        class Ended(val outcome: NfcReadOutcome) : ReadResult
    }

    private fun ended(outcome: NfcReadOutcome) = ReadResult.Ended(outcome)

    /** The peer's card, or the outcome that ended the read. */
    private fun readPeer(link: ApduLink, onStep: (NfcStep) -> Unit): ReadResult {
        val selectResponse = link.transceive(MinCardApdu.selectApdu())
        when (MinCardApdu.statusOf(selectResponse)) {
            MinCardApdu.SW_OK -> Unit
            MinCardApdu.SW_NOT_ARMED -> return ended(NfcReadOutcome.NotArmed)
            null -> return ended(NfcReadOutcome.Interrupted("SELECT"))
            else -> return ended(NfcReadOutcome.NotOurCard)
        }
        val body = MinCardApdu.bodyOf(selectResponse) ?: return ended(NfcReadOutcome.NotOurCard)
        val assembler = MinCardAssembler.fromSelectResponse(body) ?: return ended(NfcReadOutcome.NotOurCard)
        onStep(NfcStep.Found)
        onStep(NfcStep.Receiving(0, assembler.chunkCount))

        var passes = 0
        while (!assembler.isComplete) {
            val before = assembler.receivedCount
            for (index in assembler.missing()) {
                val response = link.transceive(MinCardApdu.readApdu(index))
                if (MinCardApdu.statusOf(response) != MinCardApdu.SW_OK) continue
                val chunk = MinCardApdu.bodyOf(response) ?: continue
                if (assembler.accept(index, chunk)) onStep(NfcStep.Receiving(assembler.receivedCount, assembler.chunkCount))
            }
            // A pass without a single new chunk means that it will not get
            // better: the giving side has either changed its card or dropped out.
            if (assembler.receivedCount == before) return ended(NfcReadOutcome.Interrupted("no progress"))
            if (++passes >= MAX_PASSES) return ended(NfcReadOutcome.Interrupted("too many attempts"))
        }
        return assembler.payload()?.let { ReadResult.Card(it) } ?: ended(NfcReadOutcome.Interrupted("assembly"))
    }

    private fun writeOwn(link: ApduLink, card: ByteArray, onStep: (NfcStep) -> Unit): WriteBack {
        when (MinCardApdu.statusOf(link.transceive(MinCardApdu.writeBeginApdu(card.size)))) {
            MinCardApdu.SW_OK -> Unit
            // A card side of an older build: it gave its card and takes none.
            MinCardApdu.SW_INS_NOT_SUPPORTED, MinCardApdu.SW_CLA_NOT_SUPPORTED -> return WriteBack.PEER_ONE_WAY
            else -> return WriteBack.INTERRUPTED
        }
        val total = MinCardApdu.chunkCount(card.size)
        onStep(NfcStep.Sending(0, total))
        for (index in 0 until total) {
            val response = link.transceive(MinCardApdu.updateApdu(index, MinCardApdu.chunkOf(card, index)!!))
            if (MinCardApdu.statusOf(response) != MinCardApdu.SW_OK) return WriteBack.INTERRUPTED
            onStep(NfcStep.Sending(index + 1, total))
        }
        return if (MinCardApdu.statusOf(link.transceive(MinCardApdu.writeEndApdu())) == MinCardApdu.SW_OK) {
            WriteBack.SENT
        } else {
            WriteBack.INTERRUPTED
        }
    }
}
