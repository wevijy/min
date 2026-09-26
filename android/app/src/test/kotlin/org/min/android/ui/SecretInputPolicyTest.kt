// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * `KEY-MATERIAL-TO-IME-NO-PASSWORD-KEYBOARD` — поле, через которое проходит
 * ключевой материал, обязано просить IME не запоминать введённое.
 *
 * Замер, с которого строка заведена: `PasswordVisualTransformation` стояла на
 * пяти полях, `KeyboardOptions(keyboardType = …Password)` — на двух, и оба
 * были цифровыми PIN'ами. Четыре буквенно-цифровых секрета (backup-пароль,
 * recovery-пароль на двух экранах и BIP39-мнемоника) маскировались только
 * визуально, а поле мнемоники не имело ни маскировки, ни `keyboardOptions`
 * вовсе. Разница существенна: `PasswordVisualTransformation` меняет ОТРИСОВКУ
 * и не выставляет `TYPE_TEXT_VARIATION_PASSWORD`, а обучение и подсказки
 * сторонняя клавиатура отключает именно по нему.
 *
 * Правило перечисляющее, а не про названные сайты: новое поле с маскировкой
 * покраснеет здесь само. Прибор — исходный текст ([MainSourceTree]): атрибут
 * `@Composable`-вызова в plain-JVM исполнением не снять.
 *
 * Чего этот тест НЕ утверждает: как конкретная IME поступает с
 * `TYPE_TEXT_VARIATION_PASSWORD`. Это её решение, и оно `UNCONFIRMED` —
 * проверяется только на устройстве с конкретной клавиатурой.
 */
class SecretInputPolicyTest {

    private data class FieldCall(val where: String, val args: String)

    /** Открывающая скобка каждого вызова `*TextField(` в main-исходниках. */
    private val callHead = Regex("""\b(?:Outlined|Basic)?TextField\s*\(""")

    /**
     * Разобрать каждый вызов текстового поля в его балансированный список
     * аргументов. Возвращает разобранные вызовы и число неразобранных: второе
     * обязано быть нулём, иначе «нарушений нет» значит «парсер не дошёл».
     */
    private fun parseFields(): Pair<List<FieldCall>, Int> {
        val parsed = mutableListOf<FieldCall>()
        var unbalanced = 0
        for (file in MainSourceTree.files()) {
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            for (m in callHead.findAll(mask)) {
                val open = m.range.last
                val close = MainSourceTree.matching(mask, open)
                if (close < 0) {
                    unbalanced++
                    continue
                }
                val line = MainSourceTree.lineAt(text, m.range.first)
                parsed += FieldCall(
                    where = "${MainSourceTree.relative(file)}:$line",
                    args = mask.substring(open + 1, close),
                )
            }
        }
        return parsed to unbalanced
    }

    private fun asksImeNotToLearn(args: String): Boolean =
        args.contains("KeyboardType.Password") || args.contains("KeyboardType.NumberPassword")

    @Test
    fun the_parser_sees_every_text_field_in_the_tree() {
        // Мощность против независимого счёта: сколько голов вызова видно в
        // маске — столько и должно быть разобрано. Расхождение читать как
        // «балансировщик не дошёл», а не как «полей стало меньше».
        val (parsed, unbalanced) = parseFields()
        val heads = MainSourceTree.files().sumOf { file ->
            Regex("""TextField\s*\(""").findAll(MainSourceTree.masked(file.readText())).count()
        }
        assertEquals("вызовы с неразобранным списком аргументов", 0, unbalanced)
        assertEquals("разобрано вызовов против найденных голов", heads, parsed.size)
        assertTrue("полей не видно вовсе — прибор смотрит не туда (${parsed.size})", parsed.size >= 15)
    }

    @Test
    fun every_masked_field_also_sets_a_password_keyboard_type() {
        val (parsed, _) = parseFields()
        val masked = parsed.filter { it.args.contains("PasswordVisualTransformation()") }

        // Счётчик рассмотренного: ноль замаскированных полей значил бы, что
        // шаблон устарел, а не что секретов в дереве нет.
        assertTrue("ни одного поля с маскировкой — шаблон устарел", masked.isNotEmpty())
        // …и он же — против независимого счёта по всему тексту: сайт, не
        // попавший ни в один разобранный вызов, здесь и вскроется.
        val standalone = MainSourceTree.files().sumOf { file ->
            MainSourceTree.countOf(
                MainSourceTree.masked(file.readText()),
                "PasswordVisualTransformation()",
            )
        }
        assertEquals("сайтов маскировки в тексте против попавших в разбор", standalone, masked.size)

        val offenders = masked.filterNot { asksImeNotToLearn(it.args) }.map { it.where }
        assertEquals(
            "маскировка без keyboardType: секрет уходит в словарь IME " +
                "(рассмотрено полей с маскировкой: ${masked.size}): $offenders",
            emptyList<String>(),
            offenders,
        )
    }

    @Test
    fun the_mnemonic_field_asks_the_ime_not_to_learn_although_it_is_not_masked() {
        // Единственный секрет, которого правило выше не видит ПО ПОСТРОЕНИЮ:
        // 24 слова вслепую не вводятся, поэтому маскировки у поля нет и не
        // будет, — а мастер-секретом identity фраза быть не перестаёт.
        val (parsed, _) = parseFields()
        val mnemonic = parsed.filter { it.args.contains("R.string.backup_mnem_label") }
        assertEquals("поле ввода мнемоники в дереве ровно одно: $mnemonic", 1, mnemonic.size)
        assertTrue(
            "поле BIP39-мнемоники без keyboardType (${mnemonic[0].where}): " +
                "слова уезжают в словарь клавиатуры",
            asksImeNotToLearn(mnemonic[0].args),
        )
    }
}
