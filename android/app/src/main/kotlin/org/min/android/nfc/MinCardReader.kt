// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import android.app.Activity
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import timber.log.Timber

/** How the touch ended on the READING side. */
sealed interface NfcReadOutcome {
    /**
     * The card was read in full — the bytes go to Rust for verification.
     * [writeBack] — what became of our own card in the same tap (TASK-398).
     */
    class Success(val card: ByteArray, val writeBack: WriteBack) : NfcReadOutcome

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
 * the blocking exchange runs right there — that is the reader-mode contract. The
 * sequence itself is [MinCardExchange]; TASK-398 adds the write-back of
 * [ownCard] in the same session.
 */
class MinCardReader(
    private val ownCard: () -> ByteArray?,
    private val onStep: (NfcStep) -> Unit,
    private val onOutcome: (NfcReadOutcome) -> Unit,
) : NfcAdapter.ReaderCallback {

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
            iso.use {
                // The default timeout on some controllers is hundreds of milliseconds, and on the
                // giving side the scheduler manages to intrude between SELECT and the first chunk.
                // 2 s — with a margin, and still a "touch", not a wait.
                it.timeout = TRANSCEIVE_TIMEOUT_MS
                it.connect()
                MinCardExchange.run(it::transceive, ownCard(), onStep)
            }
        } catch (e: Exception) {
            Timber.d(e, "nfc: exchange interrupted")
            NfcReadOutcome.Interrupted(e.message ?: "NFC")
        }
        onOutcome(outcome)
    }

    private companion object {
        const val TRANSCEIVE_TIMEOUT_MS = 2_000
    }
}
