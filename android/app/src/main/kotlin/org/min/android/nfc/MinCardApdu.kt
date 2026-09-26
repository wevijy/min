// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

/**
 * ONBOARD-1-NFC: APDU-протокол обмена визитками по касанию.
 *
 * Почему вообще APDU, а не «просто передать буфер». Android Beam (NDEF push
 * телефон-в-телефон) удалён в Android 14 / API 34 — `setNdefPushMessage`,
 * `setNdefPushMessageCallback`, `invokeBeam`, `isNdefPushEnabled` и
 * `setBeamPushUris*` перечислены в официальном api-diff 34 как **Removed
 * Methods**. У проекта `targetSdk 35`, поэтому живой путь ровно один: HCE
 * (`HostApduService`) на показывающей стороне + reader mode на считывающей,
 * обмен APDU поверх ISO-DEP. Роли асимметричны не по нашему выбору.
 *
 * ## Протокол
 *
 * Визитка (~7 КБ) не влезает в один APDU: короткий APDU отдаёт максимум
 * 256 байт данных за ответ, а extended-length поддерживается не везде.
 * Поэтому две команды:
 *
 * 1. `SELECT AID` — `00 A4 04 00 08 <AID> 00`.
 *    Ответ: [PROTOCOL_VERSION] ‖ `total_len` (u32 BE) ‖ `chunk_size` (u16 BE)
 *    ‖ [SW_OK]. Если сторона не в режиме «показать» — [SW_NOT_ARMED].
 * 2. `READ` — `80 B0 <idx_hi> <idx_lo> 00`, индекс чанка в P1‖P2.
 *    Ответ: байты чанка ‖ [SW_OK]. Индекс вне диапазона — [SW_BAD_INDEX].
 *
 * ## Почему чтение ИНДЕКСИРОВАННОЕ, а не потоковое
 *
 * Единственное состояние у отдающей стороны — неизменный снимок визитки.
 * Обрыв поля (телефон увели) не оставляет полусессии: считывающий просто
 * перечитывает нужные чанки. Потоковый «дай следующий» потребовал бы
 * курсора, а курсор пришлось бы чинить после каждого обрыва — а обрыв на
 * NFC норма, а не отказ.
 *
 * Весь этот файл — чистый Kotlin без `android.*`: он и есть то, что можно
 * проверить без второго аппарата (`MinCardApduTest`).
 */
object MinCardApdu {

    /**
     * AID визитки: `F0` ‖ "MINCARD". Первый ниббл `F` — proprietary-диапазон
     * ISO 7816-5 (не требует регистрации в RID).
     */
    val AID: ByteArray = byteArrayOf(
        0xF0.toByte(), 0x4D, 0x49, 0x4E, 0x43, 0x41, 0x52, 0x44,
    )

    /** Версия протокола обмена (не версия самой визитки — та своя, в Rust). */
    const val PROTOCOL_VERSION: Int = 1

    /**
     * Байт данных в одном ответе. 240 < 256 (потолок короткого APDU) с запасом
     * на реализации, которые режут ответ раньше. ~7 КБ визитки = 30 обменов,
     * это доли секунды на ISO-DEP.
     */
    const val CHUNK_SIZE: Int = 240

    /** Длина заголовка из ответа на SELECT: ver(1) ‖ total(4) ‖ chunk(2). */
    const val HEADER_LEN: Int = 7

    /**
     * Потолок принимаемой визитки. Считывающая сторона аллоцирует буфер по
     * ЧУЖОМУ числу, поэтому число обязано быть ограничено: без потолка
     * враждебная метка заказывает нам OOM одним ответом на SELECT.
     */
    const val MAX_CARD_BYTES: Int = 64 * 1024

    // -- Status words (ISO 7816-4) -----------------------------------------

    /** `90 00` — успех. */
    const val SW_OK: Int = 0x9000

    /**
     * `69 85` — «conditions of use not satisfied»: HCE-сервис зарегистрирован
     * всегда, но визитку отдаёт ТОЛЬКО когда пользователь нажал «показать».
     * Дефолт — отказ: иначе телефон раздавал бы визитку любому ридеру рядом,
     * пока экран включён.
     */
    const val SW_NOT_ARMED: Int = 0x6985

    /** `6B 00` — индекс чанка вне диапазона. */
    const val SW_BAD_INDEX: Int = 0x6B00

    /** `6D 00` — неизвестная INS. */
    const val SW_INS_NOT_SUPPORTED: Int = 0x6D00

    /** `6E 00` — неизвестный CLA. */
    const val SW_CLA_NOT_SUPPORTED: Int = 0x6E00

    /** `6F 00` — отдающая сторона сломалась; ридеру это «повтори позже». */
    const val SW_FAILED: Int = 0x6F00

    // -- Command APDUs ------------------------------------------------------

    private const val CLA_ISO: Byte = 0x00
    private const val INS_SELECT: Byte = 0xA4.toByte()
    private const val P1_SELECT_BY_NAME: Byte = 0x04
    private const val P2_FIRST_OCCURRENCE: Byte = 0x00

    private const val CLA_PROPRIETARY: Byte = 0x80.toByte()
    private const val INS_READ: Byte = 0xB0.toByte()

    /** `SELECT AID` — первая команда ридера. */
    fun selectApdu(): ByteArray =
        byteArrayOf(CLA_ISO, INS_SELECT, P1_SELECT_BY_NAME, P2_FIRST_OCCURRENCE, AID.size.toByte()) +
            AID +
            byteArrayOf(0x00)

    /** Это `SELECT` нашего AID? Хвостовой Le не обязателен. */
    fun isSelectOurAid(apdu: ByteArray): Boolean {
        if (apdu.size < 5 + AID.size) return false
        if (apdu[0] != CLA_ISO || apdu[1] != INS_SELECT) return false
        if (apdu[2] != P1_SELECT_BY_NAME || apdu[3] != P2_FIRST_OCCURRENCE) return false
        if (apdu[4].toInt() and 0xFF != AID.size) return false
        for (i in AID.indices) {
            if (apdu[5 + i] != AID[i]) return false
        }
        return true
    }

    /** `READ` чанка с индексом [index] (0-based, помещается в P1‖P2). */
    fun readApdu(index: Int): ByteArray {
        require(index in 0..0xFFFF) { "chunk index out of APDU range: $index" }
        return byteArrayOf(
            CLA_PROPRIETARY,
            INS_READ,
            ((index shr 8) and 0xFF).toByte(),
            (index and 0xFF).toByte(),
            0x00,
        )
    }

    /**
     * Индекс чанка, если [apdu] — наша команда `READ`; иначе `null`.
     *
     * `null` НЕ значит «плохой индекс»: значит «это вообще не READ». Различие
     * нужно вызывающему, чтобы ответить `6D00`/`6E00`, а не `6B00`.
     */
    fun readIndex(apdu: ByteArray): Int? {
        if (apdu.size < 4) return null
        if (apdu[0] != CLA_PROPRIETARY || apdu[1] != INS_READ) return null
        return ((apdu[2].toInt() and 0xFF) shl 8) or (apdu[3].toInt() and 0xFF)
    }

    /** CLA команды — чтобы отличить «чужой CLA» от «наш CLA, чужая INS». */
    fun isOurCla(apdu: ByteArray): Boolean =
        apdu.isNotEmpty() && (apdu[0] == CLA_PROPRIETARY || apdu[0] == CLA_ISO)

    // -- Response APDUs -----------------------------------------------------

    /** Заголовок для ответа на SELECT. */
    fun header(totalLength: Int, chunkSize: Int = CHUNK_SIZE): ByteArray {
        require(totalLength >= 0) { "totalLength must be >= 0" }
        require(chunkSize in 1..256) { "chunkSize out of APDU range: $chunkSize" }
        return byteArrayOf(
            PROTOCOL_VERSION.toByte(),
            ((totalLength shr 24) and 0xFF).toByte(),
            ((totalLength shr 16) and 0xFF).toByte(),
            ((totalLength shr 8) and 0xFF).toByte(),
            (totalLength and 0xFF).toByte(),
            ((chunkSize shr 8) and 0xFF).toByte(),
            (chunkSize and 0xFF).toByte(),
        )
    }

    /** Разобранный заголовок SELECT-ответа. */
    data class Header(val version: Int, val totalLength: Int, val chunkSize: Int)

    /**
     * Разобрать тело ответа на SELECT. `null` — чужая версия, битая длина или
     * числа вне допустимого (в т.ч. визитка больше [MAX_CARD_BYTES]).
     */
    fun parseHeader(body: ByteArray): Header? {
        if (body.size != HEADER_LEN) return null
        val version = body[0].toInt() and 0xFF
        if (version != PROTOCOL_VERSION) return null
        val total = ((body[1].toInt() and 0xFF) shl 24) or
            ((body[2].toInt() and 0xFF) shl 16) or
            ((body[3].toInt() and 0xFF) shl 8) or
            (body[4].toInt() and 0xFF)
        val chunk = ((body[5].toInt() and 0xFF) shl 8) or (body[6].toInt() and 0xFF)
        if (total !in 1..MAX_CARD_BYTES) return null
        if (chunk !in 1..256) return null
        return Header(version, total, chunk)
    }

    /** Успешный ответ: данные ‖ `90 00`. */
    fun ok(data: ByteArray): ByteArray = data + byteArrayOf(0x90.toByte(), 0x00)

    /** Ответ без данных: только status word. */
    fun statusOnly(sw: Int): ByteArray =
        byteArrayOf(((sw shr 8) and 0xFF).toByte(), (sw and 0xFF).toByte())

    /** Status word ответа; `null` — ответ короче двух байт (обрыв поля). */
    fun statusOf(response: ByteArray): Int? {
        if (response.size < 2) return null
        val hi = response[response.size - 2].toInt() and 0xFF
        val lo = response[response.size - 1].toInt() and 0xFF
        return (hi shl 8) or lo
    }

    /** Тело ответа без status word; `null` — ответ короче двух байт. */
    fun bodyOf(response: ByteArray): ByteArray? {
        if (response.size < 2) return null
        return response.copyOfRange(0, response.size - 2)
    }

    // -- Чанкинг ------------------------------------------------------------

    /** Сколько чанков в визитке длины [totalLength]. */
    fun chunkCount(totalLength: Int, chunkSize: Int = CHUNK_SIZE): Int {
        require(chunkSize > 0) { "chunkSize must be > 0" }
        if (totalLength <= 0) return 0
        return (totalLength + chunkSize - 1) / chunkSize
    }

    /**
     * Чанк [index] визитки [payload]; `null` — индекс вне диапазона.
     * Последний чанк короче остальных ровно на остаток.
     */
    fun chunkOf(payload: ByteArray, index: Int, chunkSize: Int = CHUNK_SIZE): ByteArray? {
        if (index < 0) return null
        val from = index.toLong() * chunkSize
        if (from >= payload.size) return null
        val start = from.toInt()
        val end = minOf(start + chunkSize, payload.size)
        return payload.copyOfRange(start, end)
    }
}
