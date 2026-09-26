// SPDX-License-Identifier: Apache-2.0
package org.min.android

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.google.zxing.qrcode.encoder.Encoder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `GROUP-FABRICATED-IN-OWNERS-NAME`, рука Q8b.
 *
 * Дизайн (`plans/group-role-certs-v2.md` §5.6) посчитал длины URI арифметикой
 * по коду — 177 сегодня, 246 после правки, 309 у отвергнутого варианта B, — но
 * **версия QR-кода осталась `UNCONFIRMED`**: из длины она не следует, её
 * задают режим кодирования и уровень коррекции.
 *
 * Режим здесь — **byte**, и это не выбор, а следствие: alphanumeric-алфавит
 * QR не содержит ни `?`, ни `&`, ни `=`, ни строчных букв, а в URI есть все
 * четыре. Уровень коррекции — **L**: [QRCodeWriter] без подсказок ставит
 * именно его, а приложение зовёт его без подсказок
 * (`ui/components/Qr.kt`, `QRCodeWriter().encode(content, QR_CODE, …)`).
 *
 * Прибор читается в двух форматах, чтобы совпадение не было совпадением
 * одного счётчика с самим собой:
 * 1. [Encoder.encode] → `version.versionNumber` — прямое число;
 * 2. ширина матрицы [QRCodeWriter] (то, что реально рисует приложение) —
 *    `17 + 4×версия` плюс тихая зона 4 модуля с каждой стороны.
 *
 * Пред-регистрация обоих исходов (§11, Q8b):
 * - **прошло** ⇔ 246 и 309 различаются не больше чем на одну версию И
 *   246 не тяжелее версии 12;
 * - **не прошло** ⇔ различие больше одной версии ЛИБО 246 ≥ версии 13; тогда
 *   выбор §5.6 возвращается к автору.
 */
class InviteQrVersionTest {

    private fun body(len: Int): String {
        // Ровно тот алфавит, что в URI: строчный hex и разделители.
        val head = "min://invite?gid="
        require(len > head.length)
        return head + "0123456789abcdef".repeat(len).take(len - head.length)
    }

    /** Версия QR по прямому чтению энкодера (уровень L, byte-режим). */
    private fun version(content: String): Int =
        Encoder.encode(content, ErrorCorrectionLevel.L).version.versionNumber

    /** Второй формат того же прибора: ширина матрицы, которую рисует UI. */
    private fun matrixWidth(content: String): Int =
        QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, 1, 1).width

    @Test
    fun the_two_readings_of_the_instrument_agree() {
        val quietZone = 4
        for (len in listOf(177, 246, 309)) {
            val s = body(len)
            assertEquals("длина сцены $len", len, s.length)
            val v = version(s)
            assertEquals(
                "версия $v по энкодеру не сходится с шириной матрицы на $len символах",
                17 + 4 * v + 2 * quietZone,
                matrixWidth(s),
            )
        }
    }

    @Test
    fun the_new_uri_length_stays_within_one_qr_version_of_the_rejected_variant() {
        val v177 = version(body(177))
        val v246 = version(body(246))
        val v309 = version(body(309))
        println("QR-VERSIONS byte/L: 177 -> v$v177, 246 -> v$v246, 309 -> v$v309")

        assertTrue(
            "246 символов тяжелее версии 12 (получилось v$v246) — выбор §5.6 к автору",
            v246 <= 12,
        )
        assertTrue(
            "246 (v$v246) и 309 (v$v309) разошлись больше чем на одну версию",
            v309 - v246 <= 1,
        )
        // Монотонность — контроль прибора: если бы более длинная строка дала
        // меньшую версию, мерили бы не то.
        assertTrue("v177=$v177 v246=$v246", v177 <= v246)
        assertTrue("v246=$v246 v309=$v309", v246 <= v309)
    }

    /**
     * Реальный URI, собранный тем же сборщиком, что и в проде, ложится в ту же
     * версию, что и синтетическая строка его длины. Иначе замер выше был бы про
     * строку, которой никто не показывает.
     */
    @Test
    fun the_real_built_uri_lands_in_the_same_version_as_its_synthetic_twin() {
        val real = InviteUri.build(
            groupIdHex = "a2d4c853122c0d90ec4c6212a1b660d3",
            inviterHashHex = addrHex("cd20711c21e5be5fd6535779f1c3664a"),
            inviterKeyHex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            tokenHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        assertEquals(246, real.length)
        assertEquals(version(body(246)), version(real))
    }
}
