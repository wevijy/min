// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import android.app.Activity
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import timber.log.Timber

/** How the touch ended on the READING side. */
sealed interface NfcReadOutcome {
    /** The card was read in full — the bytes go to Rust for verification. */
    class Success(val card: ByteArray) : NfcReadOutcome

    /** The peer is not in "show" mode (`6985`) — the most common slip of the gesture. */
    data object NotArmed : NfcReadOutcome

    /** The phone was touched with a non-min card: foreign AID, protocol, or not ISO-DEP. */
    data object NotOurCard : NfcReadOutcome

    /** The field vanished in the middle — the phones drifted apart. Normal, not a refusal. */
    class Interrupted(val message: String) : NfcReadOutcome
}

/**
 * ONBOARD-1-NFC: the "read" side — reader mode on top of ISO-DEP.
 *
 * [NfcAdapter.enableReaderMode] is used instead of intent filters on purpose: the exchange runs
 * exactly while the exchange screen is open, not "whenever something was touched".
 * `FLAG_READER_SKIP_NDEF_CHECK` — because we are not NDEF: the NDEF path (Beam) was
 * removed in API 34, and we have our own APDUs on top of ISO-DEP.
 *
 * [onTagDiscovered] is called by the NFC stack on ITS OWN thread (not the main one), and
 * the blocking exchange runs right there — that is the reader-mode contract.
 */
class MinCardReader(
    private val onProgress: (received: Int, total: Int) -> Unit,
    private val onOutcome: (NfcReadOutcome) -> Unit,
) : NfcAdapter.ReaderCallback {

    /**
     * How many times we fetch the missing chunks. A field drop on NFC is normal,
     * so one pass is not enough; but repeating a pass WITHOUT PROGRESS is
     * pointless, and this condition is stronger than the counter — it is what breaks the loop.
     */
    private val maxPasses = 8

    fun enable(activity: Activity) {
        val adapter = NfcAdapter.getDefaultAdapter(activity) ?: return
        adapter.enableReaderMode(
            activity,
            this,
            NfcAdapter.FLAG_READER_NFC_A or
                NfcAdapter.FLAG_READER_NFC_B or
                NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
            null,
        )
    }

    fun disable(activity: Activity) {
        NfcAdapter.getDefaultAdapter(activity)?.disableReaderMode(activity)
    }

    override fun onTagDiscovered(tag: Tag) {
        val iso = IsoDep.get(tag)
        if (iso == null) {
            onOutcome(NfcReadOutcome.NotOurCard)
            return
        }
        val outcome = try {
            iso.use { readCard(it) }
        } catch (e: Exception) {
            // The field vanished between transceives — the most ordinary outcome if the
            // phones drifted apart. Not an application error.
            Timber.d(e, "nfc: exchange interrupted")
            NfcReadOutcome.Interrupted(e.message ?: "NFC")
        }
        onOutcome(outcome)
    }

    private fun readCard(iso: IsoDep): NfcReadOutcome {
        // The default timeout on some controllers is hundreds of milliseconds, and on the
        // giving side the scheduler manages to intrude between SELECT and the first chunk.
        // 2 s — with a margin, and still a "touch", not a wait.
        iso.timeout = TRANSCEIVE_TIMEOUT_MS
        iso.connect()

        val selectResponse = iso.transceive(MinCardApdu.selectApdu())
        when (MinCardApdu.statusOf(selectResponse)) {
            MinCardApdu.SW_OK -> Unit
            MinCardApdu.SW_NOT_ARMED -> return NfcReadOutcome.NotArmed
            null -> return NfcReadOutcome.Interrupted("SELECT")
            else -> return NfcReadOutcome.NotOurCard
        }

        val body = MinCardApdu.bodyOf(selectResponse) ?: return NfcReadOutcome.NotOurCard
        val assembler = MinCardAssembler.fromSelectResponse(body)
            ?: return NfcReadOutcome.NotOurCard
        onProgress(0, assembler.chunkCount)

        var passes = 0
        while (!assembler.isComplete) {
            val before = assembler.receivedCount
            for (index in assembler.missing()) {
                val response = iso.transceive(MinCardApdu.readApdu(index))
                if (MinCardApdu.statusOf(response) != MinCardApdu.SW_OK) continue
                val chunk = MinCardApdu.bodyOf(response) ?: continue
                assembler.accept(index, chunk)
                onProgress(assembler.receivedCount, assembler.chunkCount)
            }
            // A pass without a single new chunk means that it will not get
            // better: the giving side has either changed its card or dropped out.
            if (assembler.receivedCount == before) {
                return NfcReadOutcome.Interrupted("нет прогресса")
            }
            if (++passes >= maxPasses) {
                return NfcReadOutcome.Interrupted("слишком много попыток")
            }
        }

        val card = assembler.payload() ?: return NfcReadOutcome.Interrupted("сборка")
        return NfcReadOutcome.Success(card)
    }

    private companion object {
        const val TRANSCEIVE_TIMEOUT_MS = 2_000
    }
}
