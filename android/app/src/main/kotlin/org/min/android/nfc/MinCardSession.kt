// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

/** TASK-398: how far one tap got, on either side (the screen's stages). */
sealed interface NfcStep {
    /** The two phones see each other: SELECT went through. */
    data object Found : NfcStep

    /** [done] of [total] chunks of the peer's card are here. */
    data class Receiving(val done: Int, val total: Int) : NfcStep

    /** [done] of [total] chunks of our card have gone to the peer. */
    data class Sending(val done: Int, val total: Int) : NfcStep
}

/**
 * How a session on the card side ended. [sentAll] — the reader read every
 * chunk of our card; [writeStarted] — it began writing its own back (a
 * reader of an older build never does); [received] — its card arrived whole.
 */
data class SessionEnd(val sentAll: Boolean, val writeStarted: Boolean, val received: Boolean)

/**
 * TASK-398: the card side (HCE) of the exchange in one tap, as a plain
 * state machine; [MinCardApduService] only forwards APDUs. A session starts
 * at SELECT and ends when the field goes ([deactivated]): the read half is
 * stateless as before (indexed reads of an immutable snapshot), the write
 * half collects the reader's card into a [MinCardAssembler] and hands it
 * on only whole. A half-written card is dropped with the session.
 *
 * Everything is refused while [card] is `null` (not on the exchange screen):
 * the default stays "hand nothing out, take nothing in".
 */
class MinCardSession(
    private val card: () -> ByteArray?,
    private val onStep: (NfcStep) -> Unit,
    private val onReceived: (ByteArray) -> Unit,
) {
    private var selected = false
    private var served: ByteArray? = null
    private var read = BooleanArray(0)
    private var readCount = 0
    private var incoming: MinCardAssembler? = null
    private var writeStarted = false
    private var received = false

    /** Answer one command APDU. */
    fun process(apdu: ByteArray): ByteArray {
        val armed = card() ?: return MinCardApdu.statusOnly(MinCardApdu.SW_NOT_ARMED)
        if (MinCardApdu.isSelectOurAid(apdu)) return select(armed)
        MinCardApdu.readIndex(apdu)?.let { return read(armed, it) }
        MinCardApdu.writeBeginLength(apdu)?.let { return begin(it) }
        MinCardApdu.update(apdu)?.let { (index, chunk) -> return update(index, chunk) }
        if (MinCardApdu.isWriteEnd(apdu)) return end()
        return MinCardApdu.statusOnly(
            if (MinCardApdu.isOurCla(apdu)) MinCardApdu.SW_INS_NOT_SUPPORTED else MinCardApdu.SW_CLA_NOT_SUPPORTED,
        )
    }

    /** The field is gone: report the session (`null` if none began) and forget it. */
    fun deactivated(): SessionEnd? {
        if (!selected) return null
        val end = SessionEnd(sentAll = read.isNotEmpty() && readCount == read.size, writeStarted, received)
        reset()
        return end
    }

    private fun reset() {
        selected = false
        served = null
        read = BooleanArray(0)
        readCount = 0
        incoming = null
        writeStarted = false
        received = false
    }

    private fun select(armed: ByteArray): ByteArray {
        reset()
        selected = true
        served = armed
        read = BooleanArray(MinCardApdu.chunkCount(armed.size))
        onStep(NfcStep.Found)
        return MinCardApdu.ok(MinCardApdu.header(armed.size))
    }

    private fun read(armed: ByteArray, index: Int): ByteArray {
        // A read without SELECT serves the armed card, as before TASK-398.
        val snapshot = served ?: armed
        val chunk = MinCardApdu.chunkOf(snapshot, index)
            ?: return MinCardApdu.statusOnly(MinCardApdu.SW_BAD_INDEX)
        if (index < read.size && !read[index]) {
            read[index] = true
            readCount++
            onStep(NfcStep.Sending(readCount, read.size))
        }
        return MinCardApdu.ok(chunk)
    }

    private fun begin(totalLength: Int): ByteArray {
        if (!selected) return MinCardApdu.statusOnly(MinCardApdu.SW_NO_WRITE)
        if (totalLength !in 1..MinCardApdu.MAX_CARD_BYTES) return MinCardApdu.statusOnly(MinCardApdu.SW_WRONG_DATA)
        val assembler = MinCardAssembler(
            MinCardApdu.Header(MinCardApdu.PROTOCOL_VERSION, totalLength, MinCardApdu.CHUNK_SIZE),
        )
        incoming = assembler
        writeStarted = true
        onStep(NfcStep.Receiving(0, assembler.chunkCount))
        return MinCardApdu.statusOnly(MinCardApdu.SW_OK)
    }

    private fun update(index: Int, chunk: ByteArray): ByteArray {
        val assembler = incoming ?: return MinCardApdu.statusOnly(MinCardApdu.SW_NO_WRITE)
        val before = assembler.receivedCount
        if (!assembler.accept(index, chunk)) return MinCardApdu.statusOnly(MinCardApdu.SW_BAD_INDEX)
        if (assembler.receivedCount != before) onStep(NfcStep.Receiving(assembler.receivedCount, assembler.chunkCount))
        return MinCardApdu.statusOnly(MinCardApdu.SW_OK)
    }

    private fun end(): ByteArray {
        val assembler = incoming ?: return MinCardApdu.statusOnly(MinCardApdu.SW_NO_WRITE)
        val payload = assembler.payload() ?: return MinCardApdu.statusOnly(MinCardApdu.SW_WRITE_INCOMPLETE)
        if (!received) {
            received = true
            onReceived(payload.copyOf())
        }
        return MinCardApdu.statusOnly(MinCardApdu.SW_OK)
    }
}
