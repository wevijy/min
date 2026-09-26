// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import android.app.Activity
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import timber.log.Timber

/** Чем кончилось касание на СЧИТЫВАЮЩЕЙ стороне. */
sealed interface NfcReadOutcome {
    /** Визитка вычитана целиком — байты уезжают в Rust на проверку. */
    class Success(val card: ByteArray) : NfcReadOutcome

    /** Сосед не в режиме «показать» (`6985`) — самая частая промашка жеста. */
    data object NotArmed : NfcReadOutcome

    /** Приложили не min-визитку: чужой AID, чужой протокол, не ISO-DEP. */
    data object NotOurCard : NfcReadOutcome

    /** Поле пропало на середине — телефоны развели. Норма, а не отказ. */
    class Interrupted(val message: String) : NfcReadOutcome
}

/**
 * ONBOARD-1-NFC: сторона «считать» — reader mode поверх ISO-DEP.
 *
 * [NfcAdapter.enableReaderMode] вместо intent-фильтров намеренно: обмен идёт
 * ровно пока открыт экран обмена, а не «когда что-нибудь приложили».
 * `FLAG_READER_SKIP_NDEF_CHECK` — потому что мы не NDEF: NDEF-путь (Beam)
 * удалён в API 34, у нас поверх ISO-DEP свои APDU.
 *
 * [onTagDiscovered] вызывается NFC-стеком на СВОЁМ потоке (не главном), и
 * блокирующий обмен идёт прямо там — это контракт reader mode.
 */
class MinCardReader(
    private val onProgress: (received: Int, total: Int) -> Unit,
    private val onOutcome: (NfcReadOutcome) -> Unit,
) : NfcAdapter.ReaderCallback {

    /**
     * Сколько раз добираем недостающие чанки. Обрыв поля на NFC — норма,
     * поэтому один проход мало; но проход БЕЗ ПРОГРЕССА повторять
     * бессмысленно, и это условие сильнее счётчика — оно и рвёт цикл.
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
            // Поле пропало между transceive'ами — самый обычный исход, если
            // телефоны развели. Не ошибка приложения.
            Timber.d(e, "nfc: обмен прерван")
            NfcReadOutcome.Interrupted(e.message ?: "NFC")
        }
        onOutcome(outcome)
    }

    private fun readCard(iso: IsoDep): NfcReadOutcome {
        // Дефолтный таймаут у части контроллеров — сотни миллисекунд, а на
        // отдающей стороне между SELECT и первым чанком успевает встрять
        // планировщик. 2 с — с запасом и всё ещё «касание», а не ожидание.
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
            // Проход без единого нового чанка означает, что дальше не станет
            // лучше: отдающая сторона либо сменила визитку, либо отвалилась.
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
