// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * `SEALED-PREFS-DISCIPLINE-UNENFORCED` — перечисляющая проверка «все
 * потребители [ContactPrefs] обёрнуты [SealingContactPrefs]».
 *
 * Такой проверки не было вовсе. Единственный сканирующий тест
 * (`PrefSealerInstrumentedTest`) смотрит изолированный `sec1c_itest_prefs`, а
 * не боевой `min_prefs`, — «страж есть» и «страж сторожит нужный файл» здесь
 * разные утверждения. Сырое
 * обращение к тому же файлу штатно по дизайну (`MinApp` держит там флаги
 * онбординга и тогглы), поэтому запрет на сам файл поставить нельзя —
 * проверяемо ровно то, что **каждая** реализация `ContactPrefs` уходит в
 * приложение через запечатывающий декоратор.
 *
 * Прибор — исходный текст, а не рантайм: сайты создаются в `MinApp`,
 * `MinService`, двух ViewModel'ях и на экране идентичности, и собрать их все
 * в plain-JVM нечем.
 */
class SealedPrefsDisciplineTest {

    private fun mainSources(): List<File> {
        // Рабочий каталог Gradle-теста = каталог модуля (`android/app`), но не
        // будем на это полагаться молча: если каталога нет, тест обязан
        // покраснеть, а не «ничего не найти».
        val candidates = listOf(
            File("src/main/kotlin"),
            File("app/src/main/kotlin"),
            File("android/app/src/main/kotlin"),
        )
        val root = candidates.firstOrNull { it.isDirectory }
        assertTrue(
            "не найден каталог исходников (cwd=${File(".").absolutePath}) — прибор сломан",
            root != null,
        )
        return root!!.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
    }

    @Test
    fun every_anonymous_contact_prefs_is_wrapped_in_the_sealing_decorator() {
        val anonymous = Regex("""object\s*:\s*ContactPrefs""")
        val files = mainSources()
        assertTrue("исходников не видно вовсе", files.size > 50)

        var sites = 0
        val unwrapped = mutableListOf<String>()
        for (file in files) {
            val text = file.readText()
            for (m in anonymous.findAll(text)) {
                sites++
                // Декоратор оборачивает сайт прямо на месте создания:
                // `SealingContactPrefs(\n  object : ContactPrefs { ... }, PrefSealer)`.
                val lookBack = text.substring(maxOf(0, m.range.first - 200), m.range.first)
                if (!lookBack.contains("SealingContactPrefs(")) {
                    val line = text.substring(0, m.range.first).count { it == '\n' } + 1
                    unwrapped += "${file.path}:$line"
                }
            }
        }
        // Счётчик рассмотренного: ноль сайтов значил бы «шаблон не знает формы»,
        // а не «нарушений нет».
        assertTrue("не найдено ни одного потребителя ContactPrefs — шаблон устарел", sites > 0)
        assertEquals("сырой потребитель ContactPrefs (значения лягут на диск открытым текстом): $unwrapped", emptyList<String>(), unwrapped)
    }

    @Test
    fun the_only_named_implementation_is_the_decorator_itself() {
        // Именованный класс, реализующий ContactPrefs, обошёл бы проверку выше
        // по построению: он не `object : ContactPrefs`.
        //
        // Различать надо реализацию от потребителя: `class ContactStore(private
        // val prefs: ContactPrefs)` берёт интерфейс параметром, а не наследует
        // его. Признак реализации — `ContactPrefs` в списке супертипов, то есть
        // после двоеточия, которое стоит ЗА списком параметров конструктора
        // (`) : ContactPrefs`) либо сразу за именем (`object X : ContactPrefs`).
        // Первая редакция шаблона этого не различала и объявила реализациями
        // четырёх потребителей — прибор, дающий правдоподобный ответ, тоже
        // подлежит проверке.
        val implWithCtor = Regex("""(?:class|object)\s+(\w+)\s*(?:<[^>]*>)?\s*\([^)]*\)\s*:\s*([^{\n]*)""")
        val implNoCtor = Regex("""(?:class|object)\s+(\w+)\s*(?:<[^>]*>)?\s*:\s*([^{\n]*)""")
        val found = mutableSetOf<String>()
        var declarations = 0
        for (file in mainSources()) {
            val text = file.readText()
            for (re in listOf(implWithCtor, implNoCtor)) {
                for (m in re.findAll(text)) {
                    declarations++
                    val supertypes = m.groupValues[2]
                    if (Regex("""\bContactPrefs\b""").containsMatchIn(supertypes)) {
                        found += m.groupValues[1]
                    }
                }
            }
        }
        // Счётчик рассмотренного: ноль объявлений значил бы «шаблон не знает
        // формы», а не «реализаций нет».
        assertTrue("не разобрано ни одного объявления — шаблон устарел", declarations > 20)
        assertEquals(
            "новая именованная реализация ContactPrefs (разобрано объявлений: $declarations): " +
                "обёрнута ли она — проверь и внеси сюда",
            setOf("SealingContactPrefs"),
            found,
        )
    }

    /**
     * META-1: the scalars in `MinApp.SEALED_PREF_KEYS` live in the same raw
     * `min_prefs` as the unsealed toggles, so nothing stops a new
     * `prefs.getString(KEY_PROP_NODE, null)` from reading ciphertext or
     * writing the value back in the clear. The raw form takes two arguments
     * (`getString(key, default)`, `putString(key, value)`); the sealing view
     * reads with one and writes through a variable key.
     */
    @Test
    fun sealed_scalar_keys_are_never_touched_raw() {
        val files = mainSources()
        val minApp = files.single { it.name == "MinApp.kt" }.readText()
        val block = minApp.substringAfter("val SEALED_PREF_KEYS = setOf(", "")
            .substringBefore(")")
        val names = Regex("""KEY_\w+""").findAll(block).map { it.value }.toList()
        // Counter of what was considered: an empty list means the parser lost
        // the declaration, not that there is nothing to guard.
        assertEquals("SEALED_PREF_KEYS не разобран: $names", 6, names.size)

        val raw = Regex(
            """\.(?:getString|putString)\(\s*(?:MinApp\.)?(?:${names.joinToString("|")})\s*,""",
        )
        val hits = mutableListOf<String>()
        for (file in files) {
            val text = file.readText()
            for (m in raw.findAll(text)) {
                val line = text.substring(0, m.range.first).count { it == '\n' } + 1
                hits += "${file.path}:$line"
            }
        }
        assertEquals("сырое обращение к запечатанному ключу: $hits", emptyList<String>(), hits)
    }
}
