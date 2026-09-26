// SPDX-License-Identifier: Apache-2.0
package org.min.android.nfc

import java.io.File
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * `NFC-CARD-ARMED-SURVIVES-BACKGROUNDING-AND-APPLOCK` — уход процесса в фон
 * снимает режим «отдавать визитку».
 *
 * Замер, с которого строка заведена: [MinCardHolder] — process-global
 * `@Volatile`, `disarm` имел 2 сайта на всё дерево, и единственным жизненным
 * триггером был `DisposableEffect(Unit).onDispose` NFC-экрана, то есть
 * РАЗРУШЕНИЕ композиции, а не бэкграундинг. Наблюдатель
 * `ProcessLifecycleOwner` ON_STOP в `MinApp` в тот же момент звал
 * `AppContainer.lock()` и `lockNodeDekAsync()`, а `disarm()` — нет. Телефон
 * мог стоять под PIN-гейтом и одновременно отдавать визитку скрытому ридеру;
 * цена названа докблоком [MinCardHolder] — визитка связывает адрес с
 * ФИЗИЧЕСКИМ присутствием.
 *
 * Правило формулируется через тот же момент, что гасит DEK: **каждый**
 * ON_STOP процесса обязан снять раздачу. Проверяется перечислением, а не по
 * одному починенному сайту.
 *
 * Чего тест НЕ утверждает: половину «`DisposableEffect(Unit)` не срабатывает
 * на бэкграундинге». Это семантика Compose, на устройстве она не снималась и
 * остаётся `UNCONFIRMED`; лечение от ответа не зависит — наблюдатель процесса
 * закрывает окно независимо от того, разрушалась композиция или нет.
 */
class CardArmLifecycleTest {

    @After
    fun clearHolder() {
        // Держатель — process-global; тест обязан вернуть его в дефолт, иначе
        // соседний тест в той же JVM увидит чужую взведённую визитку.
        MinCardHolder.disarm()
    }

    // ── Рантайм: сам держатель ────────────────────────────────────────────

    @Test
    fun the_holder_starts_disarmed_and_disarm_actually_clears_the_card() {
        assertFalse("дефолт — не отдавать", MinCardHolder.isArmed)
        assertNull(MinCardHolder.armedCard())

        val card = byteArrayOf(0x4D, 0x49, 0x4E, 0x01)
        MinCardHolder.arm(card)
        assertTrue("взведён", MinCardHolder.isArmed)
        assertArrayEquals(card, MinCardHolder.armedCard())

        MinCardHolder.disarm()
        // Справка об исполнении: путь «взвели → сняли» пройден целиком, а не
        // «не упало» — оба состояния прочитаны прибором.
        assertFalse("после disarm раздача обязана прекратиться", MinCardHolder.isArmed)
        assertNull("SELECT после disarm обязан получить отказ, а не байты", MinCardHolder.armedCard())
    }

    // ── Исходный текст: кто и когда зовёт disarm ──────────────────────────
    //
    // Прибор — [MainSourceTree]. Наблюдатель `ProcessLifecycleOwner` и
    // `AndroidViewModel` в plain-JVM не поднять: ON_STOP файрит система, а
    // Robolectric в модуле нет и заводить его ради одного правила незачем.

    private val onStopHead = Regex("""\boverride\s+fun\s+onStop\s*\(\s*owner\s*:""")
    private val disarmCall = "MinCardHolder.disarm()"

    private data class Handler(val where: String, val body: String, val file: File)

    /** Тело `override fun onStop(owner: …)`: блочное либо выражением. */
    private fun handlers(): Pair<List<Handler>, Int> {
        val found = mutableListOf<Handler>()
        var unparsed = 0
        for (file in MainSourceTree.files()) {
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            for (m in onStopHead.findAll(mask)) {
                val paramOpen = mask.indexOf('(', m.range.first)
                val paramClose = MainSourceTree.matching(mask, paramOpen)
                if (paramClose < 0) {
                    unparsed++
                    continue
                }
                var j = paramClose + 1
                while (j < mask.length && mask[j].isWhitespace()) j++
                val body = when {
                    j >= mask.length -> null
                    mask[j] == '{' -> MainSourceTree.matching(mask, j)
                        .takeIf { it > 0 }?.let { mask.substring(j, it + 1) }
                    mask[j] == '=' -> mask.indexOf('\n', j)
                        .let { if (it < 0) mask.length else it }
                        .let { mask.substring(j, it) }
                    else -> null
                }
                if (body == null) {
                    unparsed++
                    continue
                }
                found += Handler(
                    where = "${MainSourceTree.relative(file)}:${MainSourceTree.lineAt(text, m.range.first)}",
                    body = body,
                    file = file,
                )
            }
        }
        return found to unparsed
    }

    /** Функции файла, чьё блочное тело снимает раздачу, — для однохоповой резолвии. */
    private fun disarmingFunctions(mask: String): Set<String> {
        val names = mutableSetOf<String>()
        for (m in Regex("""\bfun\s+(\w+)\s*\(""").findAll(mask)) {
            val open = mask.indexOf('(', m.range.first)
            val close = MainSourceTree.matching(mask, open)
            if (close < 0) continue
            val brace = mask.indexOf('{', close)
            if (brace < 0) continue
            val end = MainSourceTree.matching(mask, brace)
            if (end < 0) continue
            if (mask.substring(brace, end).contains(disarmCall)) names += m.groupValues[1]
        }
        return names
    }

    @Test
    fun the_scanner_sees_the_process_lifecycle_handlers_and_the_disarm_sites() {
        val (found, unparsed) = handlers()
        val disarmSites = MainSourceTree.files().sumOf {
            MainSourceTree.countOf(MainSourceTree.masked(it.readText()), disarmCall)
        }
        // Счётчик рассмотренного: и ноль обработчиков, и ноль сайтов `disarm`
        // читаются как «шаблон не знает формы», а не как «нарушений нет».
        assertEquals("обработчики onStop с неразобранным телом", 0, unparsed)
        assertTrue("не найдено ни одного ON_STOP процесса — шаблон устарел", found.isNotEmpty())
        assertTrue("не найдено ни одного вызова $disarmCall — шаблон устарел", disarmSites > 0)
    }

    @Test
    fun every_process_stop_handler_is_registered_on_the_process_lifecycle() {
        // `onStop(owner:)` — сигнатура наблюдателя, а не Activity. Если такой
        // наблюдатель вешается не на процесс, правило ниже сторожило бы не ту
        // пару: он бы срабатывал в другой момент.
        val (found, _) = handlers()
        val offenders = found.filterNot {
            MainSourceTree.masked(it.file.readText())
                .contains("ProcessLifecycleOwner.get().lifecycle.addObserver(")
        }.map { it.where }
        assertEquals(
            "наблюдатель onStop не на ProcessLifecycleOwner — момент срабатывания другой: $offenders",
            emptyList<String>(),
            offenders,
        )
    }

    @Test
    fun every_process_stop_handler_disarms_the_card_holder() {
        val (found, _) = handlers()
        val offenders = mutableListOf<String>()
        for (h in found) {
            val direct = h.body.contains(disarmCall)
            val viaHelper = disarmingFunctions(MainSourceTree.masked(h.file.readText()))
                .any { Regex("""\b$it\s*\(""").containsMatchIn(h.body) }
            if (!direct && !viaHelper) offenders += h.where
        }
        assertEquals(
            "уход процесса в фон не снимает раздачу визитки: телефон под замком " +
                "продолжит отдавать её скрытому ридеру " +
                "(рассмотрено обработчиков: ${found.size}): $offenders",
            emptyList<String>(),
            offenders,
        )
    }
}
