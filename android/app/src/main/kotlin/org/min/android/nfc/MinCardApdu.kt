// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

/**
 * ONBOARD-1-NFC: APDU protocol for exchanging cards by tap.
 *
 * Why APDU at all rather than "just transfer a buffer". Android Beam (NDEF push
 * phone-to-phone) was removed in Android 14 / API 34 — `setNdefPushMessage`,
 * `setNdefPushMessageCallback`, `invokeBeam`, `isNdefPushEnabled` and
 * `setBeamPushUris*` are listed in the official api-diff 34 as **Removed
 * Methods**. The project has `targetSdk 35`, so the one live path is HCE
 * (`HostApduService`) on the showing side + reader mode on the reading side,
 * with APDU exchange over ISO-DEP. The roles are asymmetric not by our choice.
 *
 * ## Protocol
 *
 * A card (~7 KB) does not fit into one APDU: a short APDU returns at most
 * 256 bytes of data per response, and extended length is not supported everywhere.
 * Hence two commands:
 *
 * 1. `SELECT AID` — `00 A4 04 00 08 <AID> 00`.
 *    Response: [PROTOCOL_VERSION] ‖ `total_len` (u32 BE) ‖ `chunk_size` (u16 BE)
 *    ‖ [SW_OK]. If the side is not in "show" mode — [SW_NOT_ARMED].
 * 2. `READ` — `80 B0 <idx_hi> <idx_lo> 00`, the chunk index in P1‖P2.
 *    Response: chunk bytes ‖ [SW_OK]. An index out of range — [SW_BAD_INDEX].
 *
 * TASK-398 — the answer in the same tap (decision 2026-10-19). After
 * reading, the reader writes its own card back, mirroring the read:
 *
 * 3. `BEGIN` — `80 E2 00 00 04 <total_len u32 BE>`: the card side makes room
 *    for a card of that length (bounded by [MAX_CARD_BYTES], else
 *    [SW_WRONG_DATA]).
 * 4. `UPDATE` — `80 D6 <idx_hi> <idx_lo> Lc <chunk>`, chunks of [CHUNK_SIZE]
 *    by index, in any order. A wrong index or length — [SW_BAD_INDEX].
 * 5. `END` — `80 E4 00 00`: [SW_OK] when every chunk arrived and the card
 *    was handed on, [SW_WRITE_INCOMPLETE] otherwise.
 *
 * The SELECT header stays version 1, so a reader of an older build still
 * reads the card. The reader learns whether the card side takes a write
 * from the answer to `BEGIN`: an older card side says [SW_INS_NOT_SUPPORTED],
 * and the exchange ends one way instead of failing.
 *
 * ## Why the read is INDEXED rather than streaming
 *
 * The only state on the giving side is the immutable snapshot of the card.
 * A field drop (the phone pulled away) leaves no half-session: the reader simply
 * re-reads the needed chunks. A streaming "give me the next" would require a
 * cursor, and the cursor would have to be repaired after every drop — and a drop on
 * NFC is normal, not a failure.
 *
 * This whole file is plain Kotlin without `android.*`: it is what can be
 * verified without a second device (`MinCardApduTest`).
 */
object MinCardApdu {

    /**
     * Card AID: `F0` ‖ "MINCARD". The first nibble `F` is the proprietary range of
     * ISO 7816-5 (no registration in RID is required).
     */
    val AID: ByteArray = byteArrayOf(
        0xF0.toByte(), 0x4D, 0x49, 0x4E, 0x43, 0x41, 0x52, 0x44,
    )

    /** Version of the exchange protocol (not the card's own version — that one lives in Rust). */
    const val PROTOCOL_VERSION: Int = 1

    /**
     * Data bytes in one response. 240 < 256 (the short APDU ceiling) with a margin
     * for implementations that cut the response earlier. A ~7 KB card = 30 exchanges,
     * a fraction of a second over ISO-DEP.
     */
    const val CHUNK_SIZE: Int = 240

    /** Header length from the SELECT response: ver(1) ‖ total(4) ‖ chunk(2). */
    const val HEADER_LEN: Int = 7

    /**
     * Ceiling for an accepted card. The reading side allocates a buffer from
     * a FOREIGN number, so the number must be bounded: without a ceiling a
     * hostile tag orders an OOM from us with a single SELECT response.
     */
    const val MAX_CARD_BYTES: Int = 64 * 1024

    // -- Status words (ISO 7816-4) -----------------------------------------

    /** `90 00` — success. */
    const val SW_OK: Int = 0x9000

    /**
     * `69 85` — "conditions of use not satisfied": the HCE service is always registered,
     * but it hands out the card ONLY when the user has pressed "show".
     * The default is refusal: otherwise the phone would hand the card to any reader nearby
     * while the screen is on.
     */
    const val SW_NOT_ARMED: Int = 0x6985

    /** `6B 00` — chunk index out of range. */
    const val SW_BAD_INDEX: Int = 0x6B00

    /** `6D 00` — unknown INS. */
    const val SW_INS_NOT_SUPPORTED: Int = 0x6D00

    /** `6E 00` — unknown CLA. */
    const val SW_CLA_NOT_SUPPORTED: Int = 0x6E00

    /** `6F 00` — the giving side broke; to the reader this means "retry later". */
    const val SW_FAILED: Int = 0x6F00

    /** `6A 80` — `BEGIN` announced a card length outside 1..[MAX_CARD_BYTES]. */
    const val SW_WRONG_DATA: Int = 0x6A80

    /** `69 86` — `UPDATE` or `END` without a `BEGIN` in this session. */
    const val SW_NO_WRITE: Int = 0x6986

    /** `63 00` — `END` while chunks are still missing; nothing was handed on. */
    const val SW_WRITE_INCOMPLETE: Int = 0x6300

    // -- Command APDUs ------------------------------------------------------

    private const val CLA_ISO: Byte = 0x00
    private const val INS_SELECT: Byte = 0xA4.toByte()
    private const val P1_SELECT_BY_NAME: Byte = 0x04
    private const val P2_FIRST_OCCURRENCE: Byte = 0x00

    private const val CLA_PROPRIETARY: Byte = 0x80.toByte()
    private const val INS_READ: Byte = 0xB0.toByte()
    private const val INS_WRITE_BEGIN: Byte = 0xE2.toByte()
    private const val INS_UPDATE: Byte = 0xD6.toByte()
    private const val INS_WRITE_END: Byte = 0xE4.toByte()

    /** `SELECT AID` — the reader's first command. */
    fun selectApdu(): ByteArray =
        byteArrayOf(CLA_ISO, INS_SELECT, P1_SELECT_BY_NAME, P2_FIRST_OCCURRENCE, AID.size.toByte()) +
            AID +
            byteArrayOf(0x00)

    /** Is this a `SELECT` of our AID? A trailing Le is not required. */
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

    /** `READ` of the chunk with index [index] (0-based, fits into P1‖P2). */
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
     * The chunk index if [apdu] is our `READ` command; otherwise `null`.
     *
     * `null` does NOT mean "bad index": it means "this is not READ at all". The distinction is
     * needed by the caller to answer `6D00`/`6E00` rather than `6B00`.
     */
    fun readIndex(apdu: ByteArray): Int? {
        if (apdu.size < 4) return null
        if (apdu[0] != CLA_PROPRIETARY || apdu[1] != INS_READ) return null
        return ((apdu[2].toInt() and 0xFF) shl 8) or (apdu[3].toInt() and 0xFF)
    }

    /** TASK-398: `BEGIN` of the write-back of a card of [totalLength] bytes. */
    fun writeBeginApdu(totalLength: Int): ByteArray =
        byteArrayOf(CLA_PROPRIETARY, INS_WRITE_BEGIN, 0x00, 0x00, 0x04) + u32(totalLength)

    /** The announced length if [apdu] is our `BEGIN`; otherwise `null`. */
    fun writeBeginLength(apdu: ByteArray): Int? {
        if (apdu.size < 9 || apdu[0] != CLA_PROPRIETARY || apdu[1] != INS_WRITE_BEGIN) return null
        if (apdu[4].toInt() and 0xFF != 4) return null
        return ((apdu[5].toInt() and 0xFF) shl 24) or ((apdu[6].toInt() and 0xFF) shl 16) or
            ((apdu[7].toInt() and 0xFF) shl 8) or (apdu[8].toInt() and 0xFF)
    }

    /** TASK-398: `UPDATE` of chunk [index] of the written card. */
    fun updateApdu(index: Int, chunk: ByteArray): ByteArray {
        require(index in 0..0xFFFF) { "chunk index out of APDU range: $index" }
        require(chunk.size in 1..255) { "chunk out of short APDU range: ${chunk.size}" }
        return byteArrayOf(
            CLA_PROPRIETARY,
            INS_UPDATE,
            ((index shr 8) and 0xFF).toByte(),
            (index and 0xFF).toByte(),
            chunk.size.toByte(),
        ) + chunk
    }

    /** Index and chunk if [apdu] is our `UPDATE` with a consistent Lc; otherwise `null`. */
    fun update(apdu: ByteArray): Pair<Int, ByteArray>? {
        if (apdu.size < 6 || apdu[0] != CLA_PROPRIETARY || apdu[1] != INS_UPDATE) return null
        val lc = apdu[4].toInt() and 0xFF
        if (lc == 0 || apdu.size < 5 + lc) return null
        val index = ((apdu[2].toInt() and 0xFF) shl 8) or (apdu[3].toInt() and 0xFF)
        return index to apdu.copyOfRange(5, 5 + lc)
    }

    /** TASK-398: `END` of the write-back. */
    fun writeEndApdu(): ByteArray = byteArrayOf(CLA_PROPRIETARY, INS_WRITE_END, 0x00, 0x00)

    fun isWriteEnd(apdu: ByteArray): Boolean =
        apdu.size >= 4 && apdu[0] == CLA_PROPRIETARY && apdu[1] == INS_WRITE_END

    private fun u32(value: Int): ByteArray = byteArrayOf(
        ((value shr 24) and 0xFF).toByte(),
        ((value shr 16) and 0xFF).toByte(),
        ((value shr 8) and 0xFF).toByte(),
        (value and 0xFF).toByte(),
    )

    /** The command's CLA — to tell "a foreign CLA" from "our CLA, a foreign INS". */
    fun isOurCla(apdu: ByteArray): Boolean =
        apdu.isNotEmpty() && (apdu[0] == CLA_PROPRIETARY || apdu[0] == CLA_ISO)

    // -- Response APDUs -----------------------------------------------------

    /** Header for the SELECT response. */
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

    /** Parsed header of the SELECT response. */
    data class Header(val version: Int, val totalLength: Int, val chunkSize: Int)

    /**
     * Parse the SELECT response body. `null` — a foreign version, a broken length or
     * numbers outside the allowed range (including a card larger than [MAX_CARD_BYTES]).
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

    /** Successful response: data ‖ `90 00`. */
    fun ok(data: ByteArray): ByteArray = data + byteArrayOf(0x90.toByte(), 0x00)

    /** Response without data: only the status word. */
    fun statusOnly(sw: Int): ByteArray =
        byteArrayOf(((sw shr 8) and 0xFF).toByte(), (sw and 0xFF).toByte())

    /** Status word of the response; `null` — a response shorter than two bytes (field drop). */
    fun statusOf(response: ByteArray): Int? {
        if (response.size < 2) return null
        val hi = response[response.size - 2].toInt() and 0xFF
        val lo = response[response.size - 1].toInt() and 0xFF
        return (hi shl 8) or lo
    }

    /** Response body without the status word; `null` — a response shorter than two bytes. */
    fun bodyOf(response: ByteArray): ByteArray? {
        if (response.size < 2) return null
        return response.copyOfRange(0, response.size - 2)
    }

    // -- Chunking ------------------------------------------------------------

    /** How many chunks in a card of length [totalLength]. */
    fun chunkCount(totalLength: Int, chunkSize: Int = CHUNK_SIZE): Int {
        require(chunkSize > 0) { "chunkSize must be > 0" }
        if (totalLength <= 0) return 0
        return (totalLength + chunkSize - 1) / chunkSize
    }

    /**
     * Chunk [index] of the card [payload]; `null` — index out of range.
     * The last chunk is shorter than the others by exactly the remainder.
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
