// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File
import org.junit.Assert.assertTrue

/**
 * Прибор «исходный текст main-модуля» для правил, у которых в plain-JVM
 * рантайма нет.
 *
 * Чем набран keyboardType у поля, `remember` там или `rememberSaveable`, в
 * каком диспетчере идёт вызов — всё это свойства `@Composable`-функций и
 * lifecycle-наблюдателей. Снять их исполнением значит поднять Compose-рантайм
 * либо Robolectric, то есть завести новую зависимость ради четырёх правил.
 * Прецедент и то же обоснование — [SealedPrefsDisciplineTest].
 *
 * Граница прибора названа честно: это парсер текста, а не компилятор. Поэтому
 * каждое правило рядом со своим вердиктом печатает счётчик рассмотренного и
 * сверяет его с независимым счётом — ноль и занижение обязаны читаться как
 * «шаблон не знает формы», а не как «нарушений нет».
 */
internal object MainSourceTree {

    /**
     * Корень main-исходников — каталог ПАКЕТА, а не source set: под
     * `src/main/kotlin` лежит ровно один пакет, и координата вида
     * `ui/chat/ChatScreen.kt` совпадает с той, какой запись бэклога называет
     * сайт. Рабочий каталог Gradle-теста = каталог модуля, но полагаться на
     * это молча нельзя: нет каталога ⇒ красная рука, а не пустой разбор.
     */
    fun root(): File {
        val candidates = listOf(
            File("src/main/kotlin/org/min/android"),
            File("app/src/main/kotlin/org/min/android"),
            File("android/app/src/main/kotlin/org/min/android"),
        )
        val root = candidates.firstOrNull { it.isDirectory }
        assertTrue(
            "не найден каталог исходников (cwd=${File(".").absolutePath}) — прибор сломан",
            root != null,
        )
        return root!!
    }

    /** Все `.kt` main-модуля. */
    fun files(): List<File> =
        root().walkTopDown().filter { it.isFile && it.extension == "kt" }.sorted().toList()

    /** Путь файла относительно [root] — стабильная координата для сообщений. */
    fun relative(file: File): String = file.relativeTo(root()).path

    /** Named-сайт по пути от [root]. Нет файла ⇒ красная рука, а не пустой разбор. */
    fun file(relative: String): File {
        val f = File(root(), relative)
        assertTrue("нет файла $relative — прибор смотрит не туда (файл переехал?)", f.isFile)
        return f
    }

    /** Номер строки по смещению в тексте (1-based). */
    fun lineAt(text: String, offset: Int): Int =
        text.substring(0, offset).count { it == '\n' } + 1

    /**
     * Тот же текст той же длины, но содержимое комментариев, строковых и
     * символьных литералов забито пробелами.
     *
     * Смещения сохраняются один в один, поэтому по маске можно балансировать
     * скобки и искать подстроки, а номер строки считать по исходнику. Без
     * маски и то и другое врёт: в этом дереве комментарии длиннее кода, и
     * слова `keyboardOptions`, `rememberSaveable`, `disarm` встречаются в них
     * ровно там, где проверяется их отсутствие.
     */
    fun masked(text: String): String {
        val out = StringBuilder(text.length)
        var i = 0
        val n = text.length
        while (i < n) {
            val c = text[i]
            when {
                c == '/' && i + 1 < n && text[i + 1] == '/' -> {
                    while (i < n && text[i] != '\n') {
                        out.append(' ')
                        i++
                    }
                }
                c == '/' && i + 1 < n && text[i + 1] == '*' -> {
                    // Блочные комментарии Kotlin вкладываются — считаем глубину.
                    var depth = 0
                    while (i < n) {
                        if (text[i] == '/' && i + 1 < n && text[i + 1] == '*') {
                            depth++
                            out.append("  ")
                            i += 2
                        } else if (text[i] == '*' && i + 1 < n && text[i + 1] == '/') {
                            depth--
                            out.append("  ")
                            i += 2
                            if (depth == 0) break
                        } else {
                            out.append(if (text[i] == '\n') '\n' else ' ')
                            i++
                        }
                    }
                }
                text.startsWith("\"\"\"", i) -> {
                    out.append("   ")
                    i += 3
                    while (i < n && !text.startsWith("\"\"\"", i)) {
                        out.append(if (text[i] == '\n') '\n' else ' ')
                        i++
                    }
                    if (i < n) {
                        out.append("   ")
                        i += 3
                    }
                }
                c == '"' || c == '\'' -> {
                    val quote = c
                    out.append(' ')
                    i++
                    while (i < n && text[i] != quote && text[i] != '\n') {
                        if (text[i] == '\\' && i + 1 < n) {
                            out.append("  ")
                            i += 2
                        } else {
                            out.append(' ')
                            i++
                        }
                    }
                    if (i < n && text[i] == quote) {
                        out.append(' ')
                        i++
                    }
                }
                else -> {
                    out.append(c)
                    i++
                }
            }
        }
        check(out.length == text.length) {
            "маска изменила длину (${out.length} против ${text.length}) — смещения врут"
        }
        return out.toString()
    }

    /**
     * Индекс парного закрывающего символа для открывающего в [openIndex].
     * Считать по [masked]-тексту, иначе скобка из строки или комментария
     * уводит баланс. `-1` = пары нет.
     */
    fun matching(masked: String, openIndex: Int): Int {
        val open = masked[openIndex]
        val close = when (open) {
            '(' -> ')'
            '{' -> '}'
            '[' -> ']'
            else -> error("не открывающая скобка: '$open'")
        }
        var depth = 0
        var i = openIndex
        while (i < masked.length) {
            when (masked[i]) {
                open -> depth++
                close -> {
                    depth--
                    if (depth == 0) return i
                }
            }
            i++
        }
        return -1
    }

    /** Сколько раз [needle] встречается в [haystack] — независимый счёт. */
    fun countOf(haystack: String, needle: String): Int {
        var from = 0
        var count = 0
        while (true) {
            val at = haystack.indexOf(needle, from)
            if (at < 0) return count
            count++
            from = at + needle.length
        }
    }
}
