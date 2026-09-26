// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * ONBOARD-1-NFC: APDU-слой и чанкинг. Это ровно та часть обмена, которая
 * проверяема БЕЗ второго аппарата — peer-to-peer NFC эмулятор не
 * воспроизводит, а разбор кадров от железа не зависит.
 *
 * Размер реальной визитки взят не с потолка: 7058 Б фикс
 * (`INTRO_CARD_FIXED_LEN` = magic 1 + ver 1 + адрес 24 + core 64 + часть А
 * 1964 + часть Б 5003 + name_len 1) плюс хвост имени.
 */
class MinCardApduTest {

    private companion object {
        /** Визитка без имени — минимальный реальный размер. */
        const val CARD_FIXED_LEN = 7058
    }

    private fun payload(size: Int): ByteArray =
        ByteArray(size) { ((it * 31 + 7) and 0xFF).toByte() }

    // -- SELECT -------------------------------------------------------------

    @Test
    fun `select apdu is recognised by the emulated side`() {
        assertTrue(MinCardApdu.isSelectOurAid(MinCardApdu.selectApdu()))
    }

    @Test
    fun `select without trailing le is still recognised`() {
        // Не все ридеры дописывают Le — отказ по нему означал бы «наш AID
        // выбран, но мы не ответили», то есть тихий провал у чужого стека.
        val full = MinCardApdu.selectApdu()
        val noLe = full.copyOfRange(0, full.size - 1)
        assertTrue(MinCardApdu.isSelectOurAid(noLe))
    }

    @Test
    fun `select of a foreign aid is not ours`() {
        val foreign = MinCardApdu.selectApdu()
        foreign[6] = 0x00
        assertFalse(MinCardApdu.isSelectOurAid(foreign))
    }

    @Test
    fun `truncated select is not ours`() {
        val full = MinCardApdu.selectApdu()
        for (cut in 0 until 5 + MinCardApdu.AID.size) {
            assertFalse(
                "префикс длины $cut принят за SELECT",
                MinCardApdu.isSelectOurAid(full.copyOfRange(0, cut)),
            )
        }
    }

    @Test
    fun `read apdu is not mistaken for select`() {
        assertFalse(MinCardApdu.isSelectOurAid(MinCardApdu.readApdu(0)))
    }

    // -- READ ---------------------------------------------------------------

    @Test
    fun `read index survives the p1p2 roundtrip`() {
        for (index in listOf(0, 1, 29, 255, 256, 4095, 0xFFFF)) {
            assertEquals(index, MinCardApdu.readIndex(MinCardApdu.readApdu(index)))
        }
    }

    @Test
    fun `select is not a read`() {
        // `null` тут значит «это не READ», а не «плохой индекс» — иначе
        // отдающая сторона отвечала бы 6B00 на SELECT.
        assertNull(MinCardApdu.readIndex(MinCardApdu.selectApdu()))
    }

    @Test
    fun `index above the apdu range is refused at build time`() {
        var thrown = false
        try {
            MinCardApdu.readApdu(0x1_0000)
        } catch (e: IllegalArgumentException) {
            thrown = true
        }
        assertTrue("индекс > 0xFFFF обязан отвергаться, а не молча обрезаться", thrown)
    }

    // -- Заголовок ----------------------------------------------------------

    @Test
    fun `header roundtrips a real card size`() {
        val h = MinCardApdu.parseHeader(MinCardApdu.header(CARD_FIXED_LEN))
        assertNotNull(h)
        assertEquals(MinCardApdu.PROTOCOL_VERSION, h!!.version)
        assertEquals(CARD_FIXED_LEN, h.totalLength)
        assertEquals(MinCardApdu.CHUNK_SIZE, h.chunkSize)
    }

    @Test
    fun `header of a foreign protocol version is refused`() {
        val raw = MinCardApdu.header(CARD_FIXED_LEN)
        raw[0] = (MinCardApdu.PROTOCOL_VERSION + 1).toByte()
        assertNull(MinCardApdu.parseHeader(raw))
    }

    @Test
    fun `header with an absurd length is refused`() {
        // Чужое число, по которому мы аллоцируем буфер: без потолка это
        // заказ OOM одним ответом на SELECT.
        assertNull(MinCardApdu.parseHeader(MinCardApdu.header(MinCardApdu.MAX_CARD_BYTES + 1)))
        assertNull(MinCardApdu.parseHeader(MinCardApdu.header(0)))
    }

    @Test
    fun `header of a wrong size is refused`() {
        val raw = MinCardApdu.header(CARD_FIXED_LEN)
        assertNull(MinCardApdu.parseHeader(raw.copyOfRange(0, raw.size - 1)))
        assertNull(MinCardApdu.parseHeader(raw + byteArrayOf(0x00)))
        assertNull(MinCardApdu.parseHeader(ByteArray(0)))
    }

    // -- Status words -------------------------------------------------------

    @Test
    fun `ok response carries body and status separately`() {
        val body = payload(240)
        val resp = MinCardApdu.ok(body)
        assertEquals(MinCardApdu.SW_OK, MinCardApdu.statusOf(resp))
        assertArrayEquals(body, MinCardApdu.bodyOf(resp))
    }

    @Test
    fun `status only response has an empty body`() {
        val resp = MinCardApdu.statusOnly(MinCardApdu.SW_NOT_ARMED)
        assertEquals(MinCardApdu.SW_NOT_ARMED, MinCardApdu.statusOf(resp))
        assertEquals(0, MinCardApdu.bodyOf(resp)!!.size)
    }

    @Test
    fun `a response cut short by field loss is not a status word`() {
        // Обрыв поля даёт короткий/пустой ответ. Если бы мы читали SW из
        // чего попало, оборванный обмен выглядел бы как чужой отказ.
        assertNull(MinCardApdu.statusOf(ByteArray(0)))
        assertNull(MinCardApdu.statusOf(byteArrayOf(0x90.toByte())))
        assertNull(MinCardApdu.bodyOf(byteArrayOf(0x90.toByte())))
    }

    @Test
    fun `status word high bit does not sign extend`() {
        assertEquals(0x9000, MinCardApdu.statusOf(MinCardApdu.statusOnly(0x9000)))
        assertEquals(0x6F00, MinCardApdu.statusOf(MinCardApdu.statusOnly(0x6F00)))
        assertEquals(0x6985, MinCardApdu.statusOf(MinCardApdu.statusOnly(0x6985)))
    }

    // -- Чанкинг ------------------------------------------------------------

    @Test
    fun `a real card splits into 30 chunks`() {
        assertEquals(30, MinCardApdu.chunkCount(CARD_FIXED_LEN))
    }

    @Test
    fun `chunk count has no off by one on exact multiples`() {
        val size = MinCardApdu.CHUNK_SIZE
        assertEquals(0, MinCardApdu.chunkCount(0))
        assertEquals(1, MinCardApdu.chunkCount(1))
        assertEquals(1, MinCardApdu.chunkCount(size))
        assertEquals(2, MinCardApdu.chunkCount(size + 1))
        assertEquals(2, MinCardApdu.chunkCount(size * 2))
        assertEquals(3, MinCardApdu.chunkCount(size * 2 + 1))
    }

    @Test
    fun `chunks concatenate back into the exact card`() {
        for (size in listOf(1, 239, 240, 241, CARD_FIXED_LEN, CARD_FIXED_LEN + 64)) {
            val card = payload(size)
            val out = ArrayList<Byte>(size)
            for (i in 0 until MinCardApdu.chunkCount(size)) {
                out.addAll(MinCardApdu.chunkOf(card, i)!!.toList())
            }
            assertArrayEquals("склейка размера $size", card, out.toByteArray())
        }
    }

    @Test
    fun `last chunk is short and out of range is null`() {
        val card = payload(CARD_FIXED_LEN)
        val last = MinCardApdu.chunkCount(CARD_FIXED_LEN) - 1
        assertEquals(MinCardApdu.CHUNK_SIZE, MinCardApdu.chunkOf(card, 0)!!.size)
        assertEquals(CARD_FIXED_LEN % MinCardApdu.CHUNK_SIZE, MinCardApdu.chunkOf(card, last)!!.size)
        assertNull(MinCardApdu.chunkOf(card, last + 1))
        assertNull(MinCardApdu.chunkOf(card, -1))
    }

    @Test
    fun `a huge index does not overflow into a valid offset`() {
        // index * CHUNK_SIZE в Int переполнилось бы в отрицательное и дало
        // бы copyOfRange по чужой памяти вместо честного null.
        val card = payload(CARD_FIXED_LEN)
        assertNull(MinCardApdu.chunkOf(card, Int.MAX_VALUE))
        assertNull(MinCardApdu.chunkOf(card, 0xFFFF))
    }
}
