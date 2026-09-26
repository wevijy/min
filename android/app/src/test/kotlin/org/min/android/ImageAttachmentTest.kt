// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.min.android.ui.chat.humanSize
import org.min.android.ui.chat.packetsFor
import org.junit.Test

/**
 * MEDIA-IMAGE-RECOMPRESS: чистая арифметика ужатия.
 *
 * **Границы покрытия — важнее самих тестов.** Здесь проверяется ТОЛЬКО то,
 * что считается без Android: выбор `inSampleSize`, определение формата по
 * сигнатуре и пересчёт байтов в пакеты. Сам путь ужатия
 * ([ImageAttachment.recompress]) держится на `BitmapFactory` и
 * `Bitmap.compress`, которых в plain-JVM нет («stub!»), поэтому он этими
 * тестами **не покрыт вовсе** — ни размер результата, ни то, какой кодек
 * выиграет.
 *
 * Это не халтура, а честная граница: числа кодировщика Android даёт только
 * устройство. Прецедент в дереве — [encodeAvatar], где хостовый замер обещал
 * WebP 74–114 Б, а телефон дал пол ≈570 Б. Поэтому WebP-vs-JPEG в проде
 * решается замером на месте (кодируем оба, берём меньший), а не тестом здесь.
 */
class ImageAttachmentTest {

    // ── inSampleSize ─────────────────────────────────────────────────────

    @Test
    fun sample_size_is_one_when_already_small() {
        assertEquals(1, ImageAttachment.sampleSizeFor(800, 600, 1024))
        assertEquals(1, ImageAttachment.sampleSizeFor(1024, 768, 1024))
    }

    @Test
    fun sample_size_halves_until_next_step_would_undershoot() {
        // 4032 -> 2016 -> 1008 < 1024, поэтому останавливаемся на 2016 (sample 2).
        // Недобор здесь хуже перебора: доводить кадр вверх уже нечем.
        assertEquals(2, ImageAttachment.sampleSizeFor(4032, 3024, 1024))
        // 8192 делится до РОВНО 1024 (sample 8) — деление на 2 всё ещё
        // удовлетворяет `>= maxEdge`, и остановка происходит уже под потолком.
        // Ожидание «4» в первой редакции теста было арифметической ошибкой
        // автора, а не поведения: тест поймал меня, а не код.
        assertEquals(8, ImageAttachment.sampleSizeFor(8192, 6144, 1024))
    }

    @Test
    fun sample_size_uses_long_edge() {
        // Портретный кадр: решает высота, а не ширина.
        assertEquals(ImageAttachment.sampleSizeFor(3024, 4032, 1024), 2)
    }

    @Test
    fun sample_size_never_below_one() {
        assertTrue(ImageAttachment.sampleSizeFor(1, 1, 1024) >= 1)
    }

    // ── INBOUND-IMAGE-DECODE-NO-PIXEL-CAP ────────────────────────────────

    @Test
    fun inbound_sample_size_guarantees_the_frame_fits_under_the_cap() {
        // Именно ГАРАНТИРУЕТ — в отличие от `sampleSizeFor`, который
        // останавливается, пока кадр ещё не меньше потолка. Перечисляем
        // заголовки, включая заведомо крафченый; счётчик рассмотренного = 6.
        val headers = listOf(
            1 to 1,
            1024 to 768,
            4032 to 3024,
            8192 to 6144,
            40_000 to 40_000, // 208-байтовый PNG может объявить и такое
            Int.MAX_VALUE to 1,
        )
        var considered = 0
        for ((w, h) in headers) {
            considered++
            val sample = ImageAttachment.inboundSampleSize(w, h, ImageAttachment.MAX_INBOUND_EDGE)
            assertTrue("sample должен быть степенью двойки: $sample", sample > 0 && sample and (sample - 1) == 0)
            val longEdge = maxOf(w, h) / sample
            assertTrue(
                "кадр ${w}x$h при sample=$sample даёт длинную сторону $longEdge > потолка",
                longEdge <= ImageAttachment.MAX_INBOUND_EDGE,
            )
        }
        assertEquals(6, considered)
    }

    @Test
    fun inbound_sample_size_does_not_shrink_what_already_fits() {
        assertEquals(1, ImageAttachment.inboundSampleSize(1024, 768, 1024))
        assertEquals(1, ImageAttachment.inboundSampleSize(16, 16, 1024))
        // 1025 уже не влезает — ровно один шаг вниз.
        assertEquals(2, ImageAttachment.inboundSampleSize(1025, 10, 1024))
    }

    @Test
    fun inbound_cap_bounds_the_allocation_of_a_crafted_header() {
        // Крафченый заголовок 40000×40000 обещал декодеру 1.6 Гпикселя
        // (6.4 ГБ в ARGB_8888). После потолка — не больше 4 МиБ.
        val sample = ImageAttachment.inboundSampleSize(40_000, 40_000, ImageAttachment.MAX_INBOUND_EDGE)
        val pixels = (40_000L / sample) * (40_000L / sample)
        assertTrue("пикселей после даунсэмпла: $pixels", pixels <= 1024L * 1024L)
    }

    // ── Формат по сигнатуре ──────────────────────────────────────────────

    @Test
    fun type_of_detects_png_and_webp_and_falls_back_to_jpg() {
        val png = byteArrayOf(0x89.toByte(), 'P'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte(), 0, 0, 0, 0)
        val webp = "RIFF".toByteArray() + byteArrayOf(0, 0, 0, 0) + "WEBP".toByteArray()
        val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte())
        assertEquals("png", ImageAttachment.typeOf(png))
        assertEquals("webp", ImageAttachment.typeOf(webp))
        assertEquals("jpg", ImageAttachment.typeOf(jpeg))
    }

    @Test
    fun type_of_short_input_does_not_throw() {
        // Обрезанный файл не должен ронять выбор расширения.
        assertEquals("jpg", ImageAttachment.typeOf(ByteArray(0)))
        assertEquals("jpg", ImageAttachment.typeOf(byteArrayOf(0x89.toByte())))
    }

    // ── Пересчёт в пакеты (текст диалога) ────────────────────────────────

    @Test
    fun packets_round_up_never_to_zero() {
        assertEquals(1, packetsFor(1))
        assertEquals(1, packetsFor(414))
        assertEquals(2, packetsFor(415))
    }

    @Test
    fun packets_show_the_gap_that_justifies_the_dialog() {
        // Ровно тот разрыв, ради которого человека и спрашивают:
        // снимок с камеры против ужатого.
        assertTrue(packetsFor(4_000_000) > 9_000)
        assertTrue(packetsFor(70_000) < 200)
    }

    // ── Человекочитаемый размер ──────────────────────────────────────────

    @Test
    fun human_size_switches_units() {
        assertEquals("512 Б", humanSize(512))
        assertEquals("2 КБ", humanSize(2048))
        assertEquals("4,0 МБ", humanSize(4 * 1024 * 1024).replace('.', ','))
    }
}
