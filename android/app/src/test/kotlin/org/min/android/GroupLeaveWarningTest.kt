// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `F8-leave-warn-ui` — предупреждение при выходе из группы называет ОБА
 * последствия, и на обоих языках.
 *
 * «Покинуть группу» на нашей стороне = локальный tombstone: MLS-состояние
 * зануляется, строка остаётся ради rejoin. Нативного SelfRemove мы не шлём
 * (`GROUP-SELF-REMOVE-NO-PROPOSAL`), fan-out `min:mls_left` — это UI-подсказка,
 * а не wire-Commit: epoch остальных продвигает только последующий
 * `RemoveGroupMember` от владельца
 * (`crates/min-node/src/events.rs:851-863`). До него оставшиеся продолжают
 * шифровать и на leaf ушедшего.
 *
 * Диалог обещал только удаление локальных сообщений — то есть тот же класс,
 * что устаревший комментарий: читатель верит обещанию целиком. Проверяется
 * обещание, а не текст: ищутся слова-различители, не формулировка.
 */
class GroupLeaveWarningTest {

    /** Локаль → (слово про локальное удаление, слово про владельца, слово про ключ). */
    private val locales = mapOf(
        "values" to Triple("удален", "владелец", "ключ"),
        "values-en" to Triple("removed", "owner", "key"),
    )

    private fun resRoot(): File {
        // Рабочий каталог Gradle-теста = каталог модуля; молча на это не
        // полагаемся — не найдя дерева, тест обязан краснеть.
        val candidates =
            listOf(File("src/main/res"), File("app/src/main/res"), File("android/app/src/main/res"))
        val root = candidates.firstOrNull { it.isDirectory }
        assertTrue("не найдено src/main/res (cwd=${File(".").absolutePath}) — прибор сломан", root != null)
        return root!!
    }

    private fun leaveBody(locale: String): String {
        val xml = File(resRoot(), "$locale/strings.xml")
        assertTrue("нет ${xml.path}", xml.isFile)
        val m = Regex("""<string name="group_leave_body">(.*?)</string>""", RegexOption.DOT_MATCHES_ALL)
            .find(xml.readText())
        assertTrue("в $locale нет group_leave_body — прибор смотрит не туда", m != null)
        return m!!.groupValues[1]
    }

    @Test
    fun the_leave_dialog_names_both_consequences_in_every_locale() {
        var checked = 0
        val offenders = mutableListOf<String>()
        for ((locale, words) in locales) {
            checked++
            val body = leaveBody(locale).lowercase()
            val (localWipe, owner, key) = words
            if (!body.contains(localWipe)) offenders += "$locale: не обещает удаление локальных сообщений"
            if (!body.contains(owner)) offenders += "$locale: не сказано, что окончательно удаляет владелец"
            if (!body.contains(key)) offenders += "$locale: не сказано, что ключ остаётся в группе"
        }
        assertEquals("рассмотрено локалей", locales.size, checked)
        assertEquals("предупреждение при выходе неполное: $offenders", emptyList<String>(), offenders)
    }
}
