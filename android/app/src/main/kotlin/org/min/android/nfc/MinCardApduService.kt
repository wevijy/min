// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import android.nfc.cardemulation.HostApduService
import android.os.Bundle
import timber.log.Timber

/**
 * ONBOARD-1-NFC: сторона «показать» — эмуляция карты (HCE).
 *
 * Beam (NDEF push телефон-в-телефон) удалён в API 34, поэтому обе стороны
 * симметричными быть не могут: одна прикидывается картой, вторая её читает.
 * Жест от этого не усложняется — у QR роли ровно те же.
 *
 * Сервис БЕЗ СОСТОЯНИЯ: он держит только неизменный снимок визитки из
 * [MinCardHolder] и отвечает на индексированные чтения. Обрыв поля (телефон
 * увели на середине) не оставляет полусессии — считывающая сторона просто
 * перечитывает недостающие чанки, см. [MinCardApdu].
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
     * Поле пропало или ридер выбрал другой AID. Чистить нечего — состояния
     * нет; режим «показать» снимает UI, а не NFC-стек.
     */
    override fun onDeactivated(reason: Int) {
        Timber.d("nfc: HCE deactivated, reason=%d", reason)
    }
}
