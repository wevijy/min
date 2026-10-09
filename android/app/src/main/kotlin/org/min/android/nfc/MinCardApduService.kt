// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import android.nfc.cardemulation.HostApduService
import android.os.Bundle
import timber.log.Timber

/**
 * ONBOARD-1-NFC: the "show" side emulates a card (HCE).
 *
 * Beam (NDEF phone-to-phone push) was removed in API 34, so the two sides
 * cannot be symmetric: one pretends to be a card, the other reads it.
 * The gesture does not get more complicated because of this: QR has exactly the same roles.
 *
 * The service is STATELESS: it holds only an immutable snapshot of the card from
 * [MinCardHolder] and answers indexed reads. A field drop (the phone
 * was pulled away midway) leaves no half-session: the reading side simply
 * re-reads the missing chunks, see [MinCardApdu].
 */
class MinCardApduService : HostApduService() {

    override fun processCommandApdu(commandApdu: ByteArray?, extras: Bundle?): ByteArray {
        val apdu = commandApdu ?: return MinCardApdu.statusOnly(MinCardApdu.SW_FAILED)

        val card = MinCardHolder.armedCard()
            ?: return MinCardApdu.statusOnly(MinCardApdu.SW_NOT_ARMED)

        if (MinCardApdu.isSelectOurAid(apdu)) {
            Timber.d("nfc: SELECT, отдаём визитку %d Б", card.size)
            return MinCardApdu.ok(MinCardApdu.header(card.size))
        }

        val index = MinCardApdu.readIndex(apdu)
        if (index != null) {
            val chunk = MinCardApdu.chunkOf(card, index)
                ?: return MinCardApdu.statusOnly(MinCardApdu.SW_BAD_INDEX)
            return MinCardApdu.ok(chunk)
        }

        return MinCardApdu.statusOnly(
            if (MinCardApdu.isOurCla(apdu)) {
                MinCardApdu.SW_INS_NOT_SUPPORTED
            } else {
                MinCardApdu.SW_CLA_NOT_SUPPORTED
            },
        )
    }

    /**
     * The field is gone or the reader selected another AID. Nothing to clean up: there is no
     * state; the "show" mode is turned off by the UI, not by the NFC stack.
     */
    override fun onDeactivated(reason: Int) {
        Timber.d("nfc: HCE deactivated, reason=%d", reason)
    }
}
