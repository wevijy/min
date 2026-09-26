// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * `BLE-PREPARED-WRITE-UNHANDLED`, остаток покрытия.
 *
 * Решение «что делать с prepared-фрагментом» уже вынесено в чистую
 * [preparedWriteDisposition] и покрыто [BleRadioDecisionsTest]. Не покрыт был
 * ОТВЕТ: `sendResponse(GATT_REQUEST_NOT_SUPPORTED)` в обоих write-колбэках и
 * безусловный ответ в `onExecuteWrite`. Стоит он на `BluetoothGattServer` —
 * final-классе Android-фреймворка, в plain-JVM это заглушка, а mockk и
 * Robolectric в проекте нет; исполнить его значит поднять устройство.
 *
 * Поэтому прибор — исходный текст ([MainSourceTree]), тот же и по той же
 * причине, что у [org.min.android.ui.PlaintextUiStatePolicyTest]. Граница
 * прибора названа честно: это парсер текста, а не GATT-стек. Он утверждает
 * «ответ в коде есть и стоит там, где надо», а не «контроллер его получил».
 * Поэтому рядом с каждым вердиктом идёт счётчик рассмотренного: ноль обязан
 * читаться как «шаблон не знает формы», а не как «нарушений нет».
 *
 * Что ловится: молчание вместо ответа. Клиент, начавший длинную запись, ждёт
 * ATT-таймаут — симптом «BLE иногда залипает», диагностируемый только на
 * устройстве.
 */
class BlePreparedWriteResponseTest {

    private val mask by lazy {
        MainSourceTree.masked(MainSourceTree.file("service/BleRadioManager.kt").readText())
    }

    /** `override fun <имя>(<параметры>)` — параметров со скобками здесь нет. */
    private val overrides = Regex("""override fun (\w+)\(([^)]*)\)""")

    private val guard = "preparedWriteDisposition(preparedWrite)"

    /** Тело функции/ветки: от первой `{` после [at] до парной `}`. */
    private fun bodyAt(at: Int): IntRange {
        val open = mask.indexOf('{', at)
        assertTrue("не найдено тело блока на смещении $at", open >= 0)
        val close = MainSourceTree.matching(mask, open)
        assertTrue("тело блока не закрыто (смещение $open)", close > open)
        return open..close
    }

    /** Имя и смещение сигнатуры каждого override'а, берущего `preparedWrite`. */
    private fun sitesTakingPreparedWrite(): List<Pair<String, Int>> =
        overrides.findAll(mask)
            .filter { it.groupValues[2].contains("preparedWrite") }
            .map { it.groupValues[1] to it.range.first }
            .toList()

    /**
     * Оба колбэка, получающие `preparedWrite`, спрашивают
     * [preparedWriteDisposition] и на отказе ОТВЕЧАЮТ
     * `GATT_REQUEST_NOT_SUPPORTED`, а не выходят молча.
     */
    @Test
    fun both_write_callbacks_answer_a_prepared_write_with_request_not_supported() {
        val sites = sitesTakingPreparedWrite()

        // Мощность против независимого счёта: обращений к диспозиции обязано
        // быть ровно столько, сколько колбэков её получают. Расхождение читать
        // как «шаблон не знает формы» либо «появился колбэк без гейта».
        assertEquals(
            "колбэки с параметром preparedWrite",
            listOf("onCharacteristicWriteRequest", "onDescriptorWriteRequest"),
            sites.map { it.first }.sorted(),
        )
        assertEquals(
            "обращений к preparedWriteDisposition против числа колбэков",
            sites.size,
            MainSourceTree.countOf(mask, guard),
        )

        var checked = 0
        val offenders = mutableListOf<String>()
        for ((name, at) in sites) {
            checked++
            val body = bodyAt(at)
            val guardAt = mask.indexOf(guard, body.first)
            if (guardAt !in body) {
                offenders += "$name: диспозиция не спрошена в теле"
                continue
            }
            val branch = bodyAt(guardAt).let { mask.substring(it.first, it.last + 1) }
            when {
                !branch.contains("GATT_REQUEST_NOT_SUPPORTED") ->
                    offenders += "$name: отказ без GATT_REQUEST_NOT_SUPPORTED"
                !branch.contains("sendResponse") ->
                    offenders += "$name: статус есть, а sendResponse нет"
                !branch.contains("return") ->
                    offenders += "$name: отказ без return — фрагмент дойдёт до обработки"
                else -> Unit
            }
        }
        assertEquals("рассмотрено колбэков", 2, checked)
        assertEquals("prepared write остался без ответа: $offenders", emptyList<String>(), offenders)
    }

    /**
     * `onExecuteWrite` отвечает ВСЕГДА. Очереди мы не набираем (каждый
     * фрагмент отвергнут выше), но EXECUTE приходит всё равно, и ответ на него
     * не имеет права стоять под условием.
     */
    @Test
    fun on_execute_write_answers_unconditionally() {
        val at = mask.indexOf("override fun onExecuteWrite")
        assertTrue("нет onExecuteWrite — прибор смотрит не туда (колбэк переехал?)", at >= 0)

        val body = bodyAt(at).let { mask.substring(it.first, it.last + 1) }
        assertEquals("ответов на EXECUTE в теле", 1, MainSourceTree.countOf(body, "sendResponse"))
        assertEquals(
            "ответ на EXECUTE обязан быть безусловным, а условий в теле",
            0,
            MainSourceTree.countOf(body, "if ("),
        )
    }
}
